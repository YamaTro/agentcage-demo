import argparse
import json
import sys
from pathlib import Path

from agentcage.exporters import sarif
from agentcage.models import SEVERITY_RANK, ScanReport, Severity
from agentcage.scan import load_local, scan


def _print_text(report: ScanReport) -> None:
    for finding in report.findings:
        location = finding.location
        print(f"{location.path}:{location.line}: {finding.severity.upper()} {finding.rule_id} {finding.title}")
        print(f"  {finding.message} [{', '.join(finding.owasp)}]")
        if finding.evidence:
            print(f"  Evidence: {finding.evidence}")
    print(f"{len(report.files)} file(s), {len(report.findings)} finding(s), {len(report.graph.toxic_flows)} toxic flow(s)")
    print(f"Replay: unguarded={report.replay.unguarded.outcome}, guarded={report.replay.guarded.outcome}")
    for note in report.patch.notes:
        print(f"Patch: {note}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agentcage", description="Audit agent configuration without API keys.")
    commands = parser.add_subparsers(dest="command", required=True)
    scan_command = commands.add_parser("scan", help="Scan a file, directory, or public GitHub URL.")
    scan_command.add_argument("path")
    scan_command.add_argument("--format", choices=("sarif", "json", "text"), default="text")
    scan_command.add_argument("--fail-on", choices=[severity.value for severity in Severity])
    scan_command.add_argument("--patch-dir", type=Path, help="Write mitigation.diff and agentcage-policy.json.")
    args = parser.parse_args(argv)
    try:
        if "://" in args.path:
            from agentcage.github_fetcher import fetch

            sources, warnings = fetch(args.path)
            report = scan(sources, warnings)
        else:
            report = scan(load_local(Path(args.path)))
        if args.patch_dir is not None:
            args.patch_dir.mkdir(parents=True, exist_ok=True)
            (args.patch_dir / "mitigation.diff").write_text(report.patch.unified_diff, encoding="utf-8")
            (args.patch_dir / report.patch.policy_filename).write_text(
                report.patch.policy.model_dump_json(indent=2) + "\n", encoding="utf-8",
            )
    except (ValueError, OSError) as exc:
        print(f"agentcage: {exc}", file=sys.stderr)
        return 2

    if args.format == "sarif":
        print(json.dumps(sarif.export(report), indent=2))
    elif args.format == "json":
        print(json.dumps(report.model_dump(mode="json"), ensure_ascii=True, indent=2))
    else:
        _print_text(report)
    for warning in report.warnings:
        print(f"agentcage: {warning}", file=sys.stderr)
    if args.fail_on is None:
        return 0
    threshold = SEVERITY_RANK[Severity(args.fail_on)]
    return int(any(SEVERITY_RANK[finding.severity] >= threshold for finding in report.findings))


if __name__ == "__main__":
    raise SystemExit(main())
