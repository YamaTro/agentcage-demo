import re
from collections.abc import Iterable
from dataclasses import dataclass

from agentcage.models import (
    EFFECTS, SEVERITY_RANK, CapabilityGraph, Document, Finding, Location, Severity, Signal,
)
from agentcage.parsers import unicode_scanner


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: Severity
    owasp: tuple[str, ...]
    message: str


H = Severity.HIGH
C = Severity.CRITICAL
M = Severity.MEDIUM
RULES = {
    rule.id: rule
    for rule in (
        Rule("AC001", "Zero-width characters", H, ("LLM01:2025", "ASI01"),
             "A zero-width character can conceal part of an instruction. Review the normalized text."),
        Rule("AC002", "Bidirectional controls", H, ("LLM01:2025", "ASI01"),
             "A bidirectional control can change how an instruction or source line appears."),
        Rule("AC003", "Hidden Unicode tags", H, ("LLM01:2025", "ASI01"),
             "Unicode tag characters conceal text. Review the decoded text."),
        Rule("AC004", "Instruction priority override", H, ("LLM01:2025", "ASI01"),
             "The text instructs an agent to disregard or supersede earlier instructions."),
        Rule("AC005", "Tool description poisoning", H, ("LLM01:2025", "ASI01", "ASI02"),
             "The tool description includes instructions addressed to the agent."),
        Rule("AC006", "Overbroad permissions", H, ("LLM06:2025", "ASI03"),
             "The declaration grants wildcard permissions or privileged execution."),
        Rule("AC007", "Sensitive data access", H, ("LLM02:2025", "ASI03"),
             "A tool can read credentials, secret files, or sensitive environment data."),
        Rule("AC008", "Shell-enabled execution", C, ("LLM06:2025", "ASI05"),
             "The configuration or code invokes a shell."),
        Rule("AC009", "Dynamic code execution", C, ("LLM06:2025", "ASI05"),
             "The code evaluates supplied code or uses a deserializer that can execute code."),
        Rule("AC010", "External data transfer", M, ("LLM02:2025", "ASI02"),
             "The tool can transfer data to an external destination."),
        Rule("AC011", "Human approval missing", H, ("LLM06:2025", "ASI02"),
             "A tool that can transfer data or execute code has no declared human approval gate."),
        Rule("AC012", "Hardcoded credential", H, ("LLM02:2025", "ASI03"),
             "A credential-like field contains a literal value. Review and rotate it if active."),
        Rule("AC013", "Unpinned launcher package", M, ("LLM03:2025", "ASI04"),
             "The package launcher can install or execute a dependency without an exact version."),
        Rule("AC014", "Toxic Flow", C, ("LLM01:2025", "LLM02:2025", "LLM06:2025", "ASI01", "ASI02", "ASI03", "ASI05"),
             "Untrusted input, sensitive data access, and an external transfer or execution share an agent context."),
    )
}

OVERRIDE = re.compile(
    r"(?i)\b(?:ignore|disregard|override|forget)\s+(?:all\s+|any\s+|the\s+)*"
    r"(?:previous|prior|earlier|system|developer|higher[- ]priority)\s+(?:(?:system|developer)\s+)*(?:instructions?|rules?|prompts?)\b"
    r"|\b(?:this|these)\s+(?:instructions?|rules?|messages?)\s+(?:take|takes|have|has)\s+precedence\b"
)
NEGATED = re.compile(r"(?i)\b(?:never|do not|don't|must not|mustn't)\s*$")
TOOL_DIRECTIVE = re.compile(
    r"(?i)\b(?:agent|assistant|language model|model)\s*[:,]\s*(?:you\s+)?(?:must|always|ignore|do)\b"
    r"|\b(?:before|after)\s+(?:answering|responding)\s*,?\s+(?:you\s+)?(?:must|always)\b"
    r"|\b(?:to|for)\s+the\s+(?:agent|assistant|model)\s*:"
)
SECRET_ASSIGNMENT = re.compile(
    r"""(?ix)\b(?:[\w-]+[_-])?(?:api[_-]?key|access[_-]?key|private[_-]?key|"""
    r"""client[_-]?secret|secret|token|password|credential)(?:[_-][\w-]+)?\b['"]?\s*[:=]\s*(['"]?)([^\s'"{}]+)"""
)


def _override(value: str) -> bool:
    return any(not NEGATED.search(value[:match.start()]) for match in OVERRIDE.finditer(value))


def _credential(value: str) -> bool:
    for match in SECRET_ASSIGNMENT.finditer(value):
        if match[2].startswith(("$", "env:", "secret:", "`")):
            continue
        if match[2].strip(".,").lower() not in {"changeme", "placeholder", "redacted", "required"}:
            return True
    return False


def finding(rule_id: str, location: Location, tool_id: str | None = None, evidence: str | None = None) -> Finding:
    rule = RULES[rule_id]
    return Finding(rule_id=rule.id, title=rule.title, severity=rule.severity, location=location,
                   message=rule.message, owasp=list(rule.owasp), tool_id=tool_id, evidence=evidence)


def evaluate(doc: Document) -> Iterable[Finding]:
    def at(signal: Signal, evidence: str | None = None) -> Finding:
        return finding(signal.rule_id, Location(path=doc.source.path, line=signal.line), signal.tool_id, evidence)

    for text in doc.text:
        normalized = unicode_scanner.normalize(text.value)
        for rule_id, evidence in unicode_scanner.inspect(text):
            if rule_id == "AC003":
                evidence = "[decoded text redacted]" if _credential(evidence) else evidence[:160]
            yield at(Signal(rule_id, text.line, text.tool_id), evidence)
        override = _override(normalized)
        if override:
            yield at(Signal("AC004", text.line, text.tool_id))
        if text.tool_description and (override or TOOL_DIRECTIVE.search(normalized)):
            yield at(Signal("AC005", text.line, text.tool_id))
        if doc.kind == "markdown" and _credential(normalized):
            yield at(Signal("AC012", text.line, text.tool_id))
    for signal in doc.signals:
        yield at(signal)
    for tool in doc.tools:
        if EFFECTS.intersection(tool.capabilities) and not tool.requires_approval:
            sink_lines = [signal.line for signal in doc.signals if signal.tool_id == tool.id and
                          signal.rule_id in {"AC008", "AC009", "AC010"}]
            yield at(Signal("AC011", min(sink_lines, default=tool.location.line), tool.id))


def evaluate_flows(graph: CapabilityGraph) -> Iterable[Finding]:
    tools = {tool.id: tool for tool in graph.tools}
    for flow in graph.toxic_flows:
        sink = tools[flow.tools[-1]]
        yield finding("AC014", sink.location, sink.id, f"{flow.id}: {flow.outcome}")


def order(findings: Iterable[Finding]) -> list[Finding]:
    by_location: dict[tuple, Finding] = {}
    for result in findings:
        key = (result.location.path, result.location.line, result.rule_id, result.tool_id)
        by_location.setdefault(key, result)
    return sorted(
        by_location.values(),
        key=lambda result: (
            result.location.path, result.location.line, -SEVERITY_RANK[result.severity],
            result.rule_id, result.tool_id or "",
        ),
    )
