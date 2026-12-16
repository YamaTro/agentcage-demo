import json
from collections.abc import Iterable
from pathlib import Path

from agentcage.analyzer import graph, patcher, rules
from agentcage.models import ScanReport, Source
from agentcage.parsers import markdown_parser, mcp_parser, python_ast_parser
from agentcage.sandbox import replay

MAX_FILES = 20
MAX_BYTES = 2_000_000
PARSERS = {".json": mcp_parser, ".md": markdown_parser, ".markdown": markdown_parser, ".py": python_ast_parser}
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__"}


class ScanError(ValueError):
    pass


def parser_for(path: str):
    file = Path(path)
    return markdown_parser if file.name.lower() == ".cursorrules" else PARSERS.get(file.suffix.lower())


def load_local(path: Path) -> Iterable[Source]:
    if path.is_file():
        files = [(path, path.name)]
    elif path.is_dir():
        files = sorted(
            (file, file.relative_to(path).as_posix()) for file in path.rglob("*")
            if not SKIP_DIRS.intersection(file.relative_to(path).parts[:-1])
            and parser_for(file.name) and file.is_file() and not file.is_symlink()
        )
    else:
        raise ScanError(f"Input path does not exist: {path}")
    for file, name in files:
        if parser_for(name) is None:
            raise ScanError(f"Unsupported file: {name}. Use JSON, Markdown, .cursorrules, or Python.")
        try:
            with file.open("rb") as stream:
                data = stream.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                raise ScanError(f"{name}: File exceeds the 2 MB input limit.")
            yield Source(path=name, content=data.decode("utf-8-sig"))
        except UnicodeDecodeError as exc:
            raise ScanError(f"{name}: Expected UTF-8 text.") from exc


def scan(sources: Iterable[Source], warnings: Iterable[str] = ()) -> ScanReport:
    documents = []
    warnings = list(warnings)
    seen = set()
    for source in sources:
        if source.path in seen:
            raise ScanError(f"Duplicate source path: {source.path}")
        seen.add(source.path)
        parser = parser_for(source.path)
        if parser is None:
            warnings.append(f"{source.path}: Unsupported file type.")
            continue
        try:
            doc = parser.parse(source)
        except json.JSONDecodeError as exc:
            warnings.append(f"{source.path}:{exc.lineno}: Invalid JSON.")
            continue
        except SyntaxError as exc:
            warnings.append(f"{source.path}:{exc.lineno or 1}: Invalid Python syntax.")
            continue
        except (ValueError, RecursionError, OverflowError):
            warnings.append(f"{source.path}: Input could not be parsed.")
            continue
        documents.append(doc)
        warnings.extend(doc.warnings)
    if not documents:
        raise ScanError("No supported files were scanned." + (f" {' '.join(warnings)}" if warnings else ""))
    documents.sort(key=lambda doc: doc.source.path)
    capabilities = graph.build([tool for doc in documents for tool in doc.tools])
    findings = rules.order([
        *(finding for doc in documents for finding in rules.evaluate(doc)),
        *rules.evaluate_flows(capabilities),
    ])
    patch = patcher.generate(documents, capabilities, findings)
    return ScanReport(
        files=[doc.source.path for doc in documents], findings=findings, graph=capabilities,
        replay=replay.compare(capabilities, patch.policy), patch=patch, warnings=warnings,
    )
