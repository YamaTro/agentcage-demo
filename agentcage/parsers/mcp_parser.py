import json
import re
from bisect import bisect_right
from collections.abc import Iterator

from agentcage.models import Capability, Document, JsonPath, Signal, Source, Text
from agentcage.parsers.capabilities import SECRET_NAME, classify, sensitive_path

WHITESPACE = re.compile(r"[ \t\r\n]*")
APPROVAL_KEYS = ("requiresApproval", "requires_approval", "humanApproval")


class JsonSourceMap:
    """Index JSON values by structural path while preserving physical line numbers."""

    def __init__(self, content: str) -> None:
        self.content = content
        self.decoder = json.JSONDecoder()
        self.linebreaks = [match.start() for match in re.finditer("\n|\r(?!\n)", content)]
        self.lines: dict[JsonPath, int] = {}

    def index(self, data: object, path: JsonPath = (), offset: int = 0) -> int:
        offset = WHITESPACE.match(self.content, offset).end()
        self.lines[path] = bisect_right(self.linebreaks, offset) + 1
        if isinstance(data, dict):
            offset += 1
            for index, (expected_key, value) in enumerate(data.items()):
                offset = WHITESPACE.match(self.content, offset).end() + bool(index)
                key, offset = self.decoder.raw_decode(self.content, WHITESPACE.match(self.content, offset).end())
                if key != expected_key:
                    raise ValueError("Object keys could not be mapped to source lines.")
                offset = self.index(value, path + (key,), WHITESPACE.match(self.content, offset).end() + 1)
            return WHITESPACE.match(self.content, offset).end() + 1
        if isinstance(data, list):
            offset += 1
            for index, value in enumerate(data):
                offset = WHITESPACE.match(self.content, offset).end() + bool(index)
                offset = self.index(value, path + (index,), offset)
            return WHITESPACE.match(self.content, offset).end() + 1
        return self.decoder.raw_decode(self.content, offset)[1]


def _unique_keys(pairs: list[tuple[str, object]]) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON object key.")
    return result


def _reject_constant(value: str) -> None:
    raise ValueError("Non-standard JSON number.")


def _walk(data: object, path: JsonPath = ()) -> Iterator[tuple[JsonPath, object]]:
    yield path, data
    if isinstance(data, dict):
        for key, value in data.items():
            yield from _walk(value, path + (key,))
    if isinstance(data, list):
        for index, value in enumerate(data):
            yield from _walk(value, path + (index,))


def _definitions(data: object, path: JsonPath = ()) -> Iterator[tuple[JsonPath, str, dict, bool]]:
    if isinstance(data, list):
        for index, value in enumerate(data):
            yield from _definitions(value, path + (index,))
        return
    if not isinstance(data, dict):
        return
    if isinstance(data.get("function"), dict):
        yield from _definitions(data["function"], path + ("function",))
        return
    if isinstance(data.get("name"), str):
        yield path, data["name"], data, False
    for key in ("mcpServers", "servers"):
        if isinstance(data.get(key), dict):
            for name, server in data[key].items():
                if isinstance(server, dict):
                    server_path = path + (key, name)
                    yield server_path, name, server, True
                    yield from _definitions(server.get("tools"), server_path + ("tools",))
    if isinstance(data.get("tools"), dict):
        for name, tool in data["tools"].items():
            if isinstance(tool, dict):
                yield path + ("tools", name), name, tool, False
    elif isinstance(data.get("tools"), list):
        yield from _definitions(data["tools"], path + ("tools",))
    if isinstance(data.get("result"), dict):
        yield from _definitions(data["result"], path + ("result",))


def _unpinned(command: str, args: list[str]) -> bool:
    if command not in {"npx", "uvx", "bunx", "pipx"}:
        return False
    positional = [arg for arg in args if not arg.startswith("-")]
    if command == "pipx" and positional and positional[0] == "run":
        positional.pop(0)
    if not positional:
        return False
    package = positional[0].removeprefix("@")
    if command in {"npx", "bunx"}:
        return re.search(r"@\d+\.\d+\.\d+(?:[-+][\w.-]+)?$", package) is None
    return re.search(r"==\d+(?:\.[\w+-]+)*$", package) is None


def parse(source: Source) -> Document:
    data = json.loads(source.content, object_pairs_hook=_unique_keys, parse_constant=_reject_constant)
    if not isinstance(data, (dict, list)):
        raise ValueError("Expected a JSON object or array for MCP or tool schemas.")
    locations = JsonSourceMap(source.content)
    locations.index(data)
    doc = Document(source=source, kind="json", data=data)
    tool_by_path: dict[JsonPath, str] = {}
    for path, name, definition, server in _definitions(data):
        if definition.get("disabled") is True:
            continue
        description = definition.get("description")
        capabilities = classify(
            name, description if isinstance(description, str) else "", definition.get("capabilities"),
        )
        command = definition.get("command")
        args = definition.get("args")
        args = [arg for arg in args if isinstance(arg, str)] if isinstance(args, list) else []
        permissions = definition.get("permissions")
        broad = permissions == "*" or isinstance(permissions, list) and "*" in permissions
        broad = broad or "--privileged" in args
        if server and isinstance(command, str):
            executable = re.split(r"[/\\]", command)[-1].lower()
            shell = executable.removesuffix(".exe") in {"bash", "sh", "zsh", "cmd", "powershell", "pwsh"}
            if shell:
                capabilities.add(Capability.EXECUTION)
            if any(sensitive_path(arg) for arg in args):
                capabilities.add(Capability.SENSITIVE_ACCESS)
        else:
            shell = definition.get("shell") is True
            executable = ""
            if shell:
                capabilities.add(Capability.EXECUTION)
        tool = doc.tool(name, locations.lines.get(path + ("name",), locations.lines[path]), capabilities,
                        any(definition.get(key) is True for key in APPROVAL_KEYS))
        tool_by_path[path] = tool.id
        # A function schema's parent carries its callable registration.
        doc.tool_paths[tool.id] = path[:-1] if path[-1:] == ("function",) else path
        signals = [
            (broad, "AC006", "permissions" if permissions is not None else "args"),
            (Capability.SENSITIVE_ACCESS in capabilities, "AC007", "description"),
            (shell, "AC008", "command" if server else "shell"),
            (Capability.EXTERNAL_EXFIL in capabilities, "AC010", "description"),
            (_unpinned(executable, args), "AC013", "args"),
        ]
        for present, rule, field in signals:
            if present:
                doc.signals.append(Signal(rule, locations.lines.get(path + (field,), tool.location.line), tool.id))

    for path, value in _walk(data):
        tool_id = None
        for length in range(len(path), -1, -1):
            if (tool_id := tool_by_path.get(path[:length])) is not None:
                break
        key = path[-1] if path else None
        line = locations.lines[path]
        if isinstance(key, str):
            doc.text.append(Text(key, line, tool_id, path=path))
        if isinstance(value, str):
            doc.text.append(Text(value, line, tool_id, tool_id is not None and key == "description", path))
            if isinstance(key, str) and SECRET_NAME.fullmatch(key) and value.strip() and not _is_reference(value):
                doc.signals.append(Signal("AC012", line, tool_id, path))
    return doc


def _is_reference(value: str) -> bool:
    return value.startswith(("${", "$", "{{", "env:", "secret:")) or value.lower() in {
        "changeme", "placeholder", "redacted", "required",
    }
