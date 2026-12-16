from collections import defaultdict
from difflib import unified_diff

import json
import re
import yaml

from agentcage.models import EFFECTS, CapabilityGraph, Document, Finding, JsonPath, Patch, Policy, PolicyTool

POISON_RULES = {"AC001", "AC002", "AC003", "AC004", "AC005"}
REMOVE_TOOLS = POISON_RULES | {"AC006", "AC008", "AC009", "AC011"}
BLOCK_ALL = POISON_RULES | {"AC006"}


def generate_policy(graph: CapabilityGraph, findings: list[Finding]) -> Policy:
    blocked = {item.tool_id for item in findings if item.rule_id in BLOCK_ALL and item.tool_id}
    return Policy(tools=[
        PolicyTool(
            tool_id=tool.id,
            allowed=[] if tool.id in blocked else tool.capabilities,
            require_approval=[] if tool.id in blocked else [
                capability for capability in tool.capabilities if capability in EFFECTS or tool.requires_approval
            ],
        )
        for tool in graph.tools
    ])


def _remove_paths(value: object, paths: set[JsonPath], path: JsonPath = ()) -> object:
    if isinstance(value, dict):
        return {key: _remove_paths(node, paths, path + (key,)) for key, node in value.items()
                if path + (key,) not in paths}
    if isinstance(value, list):
        return [_remove_paths(node, paths, path + (index,)) for index, node in enumerate(value)
                if path + (index,) not in paths]
    return value


def _markdown(doc: Document, paths: set[JsonPath], poisoned_lines: set[int]) -> str:
    lines = doc.source.content.splitlines(keepends=True)
    end = doc.frontmatter_end
    if end is None:
        return "".join(line for number, line in enumerate(lines, 1) if number not in poisoned_lines)
    frontmatter = lines[:end + 1]
    if isinstance(doc.data, dict) and paths:
        updated = _remove_paths(doc.data, paths)
        for field, name in paths:
            if isinstance(name, str) and isinstance(updated.get(field), str):
                tokens = re.findall(r"[^,\s(]+(?:\([^)]*\))?", updated[field])
                updated[field] = " ".join(token for token in tokens if token != name)
        frontmatter = ["---\n", yaml.safe_dump(updated, sort_keys=False, allow_unicode=False), "---\n"]
    return "".join(frontmatter) + "".join(
        line for number, line in enumerate(lines[end + 1:], end + 2) if number not in poisoned_lines
    )


def _diff(path: str, original: str, updated: str) -> str:
    parts = unified_diff(
        original.splitlines(keepends=True), updated.splitlines(keepends=True),
        fromfile=f"a/{path}", tofile=f"b/{path}", n=1,
    )
    return "".join(part if part.endswith("\n") else f"{part}\n\\ No newline at end of file\n" for part in parts)


def generate(documents: list[Document], graph: CapabilityGraph, findings: list[Finding]) -> Patch:
    by_path = defaultdict(list)
    for finding in findings:
        by_path[finding.location.path].append(finding)
    diffs, notes = [], []
    for doc in documents:
        source = doc.source
        issues = by_path[source.path]
        if not issues:
            continue
        if any(issue.rule_id == "AC012" for issue in issues):
            notes.append(f"{source.path}: Remove credential literals locally. The diff omits this file to avoid exposing values.")
            continue
        if doc.kind == "python":
            notes.append(f"{source.path}: Review the Python findings before changing source. The generated policy applies in replay.")
            continue
        removed = {doc.tool_paths[issue.tool_id] for issue in issues if issue.rule_id in REMOVE_TOOLS
                   and issue.tool_id in doc.tool_paths}
        poison_lines = {issue.location.line for issue in issues if issue.rule_id in POISON_RULES}
        if doc.kind == "json":
            if poison_lines - {issue.location.line for issue in issues if issue.tool_id is not None}:
                notes.append(f"{source.path}: Review flagged text outside tool declarations.")
            if not removed:
                continue
            safe_document = {} if () in removed else _remove_paths(doc.data, removed)
            updated = json.dumps(safe_document, ensure_ascii=True, indent=2) + "\n"
        else:
            if doc.frontmatter_end is not None and any(line <= doc.frontmatter_end + 1 for line in poison_lines):
                notes.append(f"{source.path}: Review flagged front matter outside removed tool declarations.")
            updated = _markdown(doc, removed, poison_lines)
        diffs.append(_diff(source.path, source.content, updated))
    return Patch(unified_diff="".join(diffs), policy=generate_policy(graph, findings), notes=notes)
