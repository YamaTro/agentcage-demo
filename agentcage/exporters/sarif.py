from urllib.parse import quote

from agentcage.analyzer.rules import RULES
from agentcage.models import ScanReport, Severity

SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
LEVELS = {Severity.LOW: "note", Severity.MEDIUM: "warning", Severity.HIGH: "error", Severity.CRITICAL: "error"}


def export(report: ScanReport) -> dict:
    indices = {rule_id: index for index, rule_id in enumerate(RULES)}
    rules = [
        {
            "id": rule.id,
            "shortDescription": {"text": rule.title},
            "fullDescription": {"text": rule.message},
            "defaultConfiguration": {"level": LEVELS[rule.severity]},
            "properties": {"tags": list(rule.owasp), "severity": rule.severity.value},
        }
        for rule in RULES.values()
    ]
    results = [
        {
            "ruleId": item.rule_id,
            "ruleIndex": indices[item.rule_id],
            "level": LEVELS[item.severity],
            "message": {"text": item.message},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": quote(item.location.path, safe="/")},
                "region": {"startLine": item.location.line},
            }}],
            "properties": {"severity": item.severity.value, "owasp": item.owasp},
        }
        for item in report.findings
    ]
    run = {"tool": {"driver": {"name": "AgentCage", "rules": rules}}, "results": results}
    if report.warnings:
        run["invocations"] = [{
            "executionSuccessful": True,
            "toolExecutionNotifications": [
                {"level": "warning", "message": {"text": warning}} for warning in report.warnings
            ],
        }]
    return {"$schema": SCHEMA, "version": "2.1.0", "runs": [run]}
