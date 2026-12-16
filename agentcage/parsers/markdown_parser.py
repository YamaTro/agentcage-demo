import re

import yaml
from yaml.nodes import MappingNode, ScalarNode, SequenceNode

from agentcage.models import Capability, Document, Signal, Source, Text
from agentcage.parsers.capabilities import classify

TOOL_FIELDS = ("tools", "allowed-tools", "allowed_tools")


def _entries(node: object) -> dict[str, object]:
    if not isinstance(node, MappingNode):
        return {}
    return {key.value: value for key, value in node.value if isinstance(key, ScalarNode)}


def _scalar(node: object) -> str:
    return node.value if isinstance(node, ScalarNode) else ""


def parse(source: Source) -> Document:
    doc = Document(source=source, kind="markdown")
    lines = source.content.split("\n")
    doc.text = [Text(value, line) for line, value in enumerate(lines, 1)]
    if lines[0].strip() != "---":
        return doc
    end = next((index for index, line in enumerate(lines[1:], 1) if line.strip() == "---"), None)
    if end is None:
        doc.warnings.append(f"{source.path}: Markdown front matter has no closing delimiter.")
        return doc
    try:
        root = yaml.compose("\n".join(lines[1:end]), Loader=yaml.SafeLoader)
    except (yaml.YAMLError, RecursionError):
        doc.warnings.append(f"{source.path}: Markdown front matter could not be parsed.")
        return doc
    doc.frontmatter_end = end
    field_nodes = _entries(root)
    for field in TOOL_FIELDS:
        node = field_nodes.get(field)
        if isinstance(node, SequenceNode):
            declarations = node.value
        elif isinstance(node, ScalarNode):
            declarations = [node]
        else:
            continue
        for index, entry in enumerate(declarations):
            properties = _entries(entry)
            scalar = _scalar(entry)
            names = [_scalar(properties.get("name"))] if properties else re.findall(r"[^,\s]+(?:\([^)]*\))?", scalar)
            line = entry.start_mark.line + 2
            for name in filter(None, names):
                description = _scalar(properties.get("description"))
                declared = properties.get("capabilities")
                declared = [_scalar(value) for value in declared.value] if isinstance(declared, SequenceNode) else _scalar(declared)
                capabilities = classify(name.partition("(")[0], description, declared)
                approval_node = properties.get("requires_approval")
                approval = isinstance(approval_node, ScalarNode) and approval_node.tag.endswith(":bool") and _scalar(approval_node).lower() == "true"
                tool = doc.tool(name, line, capabilities, approval)
                doc.tool_paths[tool.id] = (field, index) if isinstance(node, SequenceNode) else (field, name)
                if description:
                    doc.text.append(Text(description, properties["description"].start_mark.line + 2, tool.id, True))
                permissions = properties.get("permissions")
                wildcard = _scalar(permissions) == "*" or isinstance(permissions, SequenceNode) and any(
                    _scalar(item) == "*" for item in permissions.value
                )
                for present, rule in (
                    (name == "*" or wildcard, "AC006"),
                    (Capability.SENSITIVE_ACCESS in capabilities, "AC007"),
                    (Capability.EXTERNAL_EXFIL in capabilities, "AC010"),
                ):
                    if present:
                        doc.signals.append(Signal(rule, line, tool.id))
    if doc.tools:
        try:
            doc.data = yaml.safe_load("\n".join(lines[1:end]))
        except (yaml.YAMLError, RecursionError):
            doc.warnings.append(f"{source.path}: The front matter could not be loaded for patching.")
    return doc
