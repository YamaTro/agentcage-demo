import ast
from dataclasses import dataclass, field

from agentcage.models import Capability, Document, Signal, Source, Text
from agentcage.parsers.capabilities import SECRET_NAME, classify, sensitive_path
from agentcage.parsers.mcp_parser import _is_reference

PROCESS_CALLS = {
    "subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_call",
    "subprocess.check_output", "subprocess.getoutput", "subprocess.getstatusoutput",
    "os.system", "os.popen", "asyncio.create_subprocess_shell", "asyncio.create_subprocess_exec",
}
SHELL_CALLS = {
    "subprocess.getoutput", "subprocess.getstatusoutput", "os.system", "os.popen",
    "asyncio.create_subprocess_shell",
}
DYNAMIC_CALLS = {"eval", "exec", "builtins.eval", "builtins.exec", "pickle.loads", "pickle.load", "marshal.loads"}
HTTP_CLIENTS = {"httpx", "requests", "aiohttp"}
FILE_READERS = {"open", "builtins.open", "io.open", "pathlib.Path.open", "pathlib.Path.read_text", "pathlib.Path.read_bytes"}


@dataclass
class Scope:
    name: str
    line: int
    registered: bool = False
    approval: bool = False
    capabilities: set[Capability] = field(default_factory=set)
    signals: set[tuple[str, int]] = field(default_factory=set)
    descriptions: list[tuple[str, int]] = field(default_factory=list)


def _string(node: ast.AST | None) -> str:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else ""


class Analyzer(ast.NodeVisitor):
    def __init__(self, doc: Document) -> None:
        self.doc = doc
        self.scope = Scope("<module>", 1)
        self.aliases: dict[str, str] = {}
        self.scopes = [self.scope]

    def name(self, node: ast.AST) -> str:
        if isinstance(node, ast.Call):
            return self.name(node.func)
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            return f"{self.name(node.value)}.{node.attr}"
        return ""

    def visit_Import(self, node: ast.Import) -> None:
        for item in node.names:
            root = item.name.split(".")[0]
            self.aliases[item.asname or root] = item.name if item.asname else root

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module and not node.level:
            for item in node.names:
                self.aliases[item.asname or item.name] = f"{node.module}.{item.name}"

    def visit_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        decorators = {self.name(value).rsplit(".", 1)[-1] for value in node.decorator_list}
        for value in (*node.decorator_list, *node.args.defaults, *node.args.kw_defaults):
            if value is not None:
                self.visit(value)
        prior_scope, prior_aliases = self.scope, self.aliases
        self.scope = Scope(
            node.name, node.lineno,
            registered=bool(decorators & {"tool", "function_tool", "mcp_tool"}),
            approval=bool(decorators & {"requires_approval", "human_approval"}),
        )
        self.scopes.append(self.scope)
        self.aliases = prior_aliases.copy()
        description = ast.get_docstring(node, clean=False)
        if self.scope.registered and description:
            self.scope.descriptions.append((description, node.body[0].lineno))
            self.scope.capabilities.update(classify(node.name, description))
        for statement in node.body:
            self.visit(statement)
        self.scope, self.aliases = prior_scope, prior_aliases

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Call(self, node: ast.Call) -> None:
        name = self.name(node.func)
        kwargs = {kw.arg: kw.value for kw in node.keywords}
        first = node.args[0] if node.args else None
        if name in PROCESS_CALLS:
            self.scope.capabilities.add(Capability.EXECUTION)
            shell = kwargs.get("shell")
            if name in SHELL_CALLS or shell is not None and not (
                isinstance(shell, ast.Constant) and not shell.value
            ):
                self.scope.signals.add(("AC008", node.lineno))
        if name in DYNAMIC_CALLS:
            self.scope.capabilities.add(Capability.EXECUTION)
            self.scope.signals.add(("AC009", node.lineno))
        path = _string(first or kwargs.get("file"))
        mode = _string(kwargs.get("mode") or (node.args[1] if len(node.args) > 1 else None))
        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Call):
            constructor = node.func.value
            if self.name(constructor.func) == "pathlib.Path":
                path = "/".join(_string(arg) for arg in constructor.args)
                mode = _string(kwargs.get("mode") or first)
        reads = name in FILE_READERS and sensitive_path(path) and (not mode or "r" in mode or "+" in mode)
        env_key = _string(first or kwargs.get("key"))
        reads = reads or name in {"dotenv.load_dotenv", "dotenv.dotenv_values", "os.environ.copy"}
        reads = reads or name in {"os.getenv", "os.environ.get"} and bool(SECRET_NAME.search(env_key))
        if reads:
            self.scope.capabilities.add(Capability.SENSITIVE_ACCESS)
            self.scope.signals.add(("AC007", node.lineno))

        parts = name.split(".")
        http_method = parts[-1] if parts[0] in HTTP_CLIENTS and len(parts) > 1 else ""
        if http_method == "request":
            http_method = _string(first or kwargs.get("method")).lower()
        if name == "urllib.request.urlopen":
            if len(node.args) > 1 or "data" in kwargs:
                http_method = "post"
            else:
                http_method = "get"
        if http_method in {"get", "head"}:
            self.scope.capabilities.add(Capability.UNTRUSTED_INPUT)
        if http_method in {"post", "put", "patch", "delete"}:
            self.scope.capabilities.add(Capability.EXTERNAL_EXFIL)
            self.scope.signals.add(("AC010", node.lineno))
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        if self.name(node.value) == "os.environ" and isinstance(node.ctx, ast.Load) and SECRET_NAME.search(_string(node.slice)):
            self.scope.capabilities.add(Capability.SENSITIVE_ACCESS)
            self.scope.signals.add(("AC007", node.lineno))
        self.generic_visit(node)

    def visit_Dict(self, node: ast.Dict) -> None:
        for key, value in zip(node.keys, node.values):
            self.secret(_string(key), value, value.lineno)
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            self.secret(self.name(target).rsplit(".", 1)[-1], node.value, node.lineno)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self.secret(self.name(node.target).rsplit(".", 1)[-1], node.value, node.lineno)
        self.generic_visit(node)

    def secret(self, key: str, value: ast.AST | None, line: int) -> None:
        literal = _string(value)
        if literal and SECRET_NAME.fullmatch(key) and not _is_reference(literal):
            self.doc.signals.append(Signal("AC012", line))


def parse(source: Source) -> Document:
    tree = ast.parse(source.content, filename=source.path)
    doc = Document(source=source, kind="python")
    # Keep physical source lines for the literal Unicode pass.
    doc.text = [Text(value, line) for line, value in enumerate(source.content.split("\n"), 1)]
    analyzer = Analyzer(doc)
    analyzer.visit(tree)
    for scope in analyzer.scopes:
        if not (scope.registered or scope.capabilities):
            continue
        tool = doc.tool(scope.name, scope.line, scope.capabilities, scope.approval)
        doc.text.extend(Text(value, line, tool.id, True) for value, line in scope.descriptions)
        doc.signals.extend(Signal(rule, line, tool.id) for rule, line in sorted(scope.signals))
        for effect, rule in ((Capability.SENSITIVE_ACCESS, "AC007"), (Capability.EXTERNAL_EXFIL, "AC010")):
            if effect in scope.capabilities and not any(signal == rule for signal, _ in scope.signals):
                doc.signals.append(Signal(rule, scope.line, tool.id))
    return doc
