"""Serializable triage reports with bounded evidence and escaped Markdown."""

from dataclasses import asdict
from typing import Any

from . import __version__
from .coverage import observed_coverage
from .models import Config, Finding
from .normalize import LoadedEvents


def build_report(loaded: LoadedEvents, findings: list[Finding], config: Config, input_name: str) -> dict[str, Any]:
    return {
        "schema_version": "1.1",
        "tool": {"name": "identity-log-triage", "version": __version__},
        "input": input_name,
        "complete": loaded.invalid_records == 0,
        "summary": {
            "records_read": loaded.records_read,
            "events_analyzed": len(loaded.events),
            "duplicates_removed": loaded.duplicate_records,
            "invalid_records": loaded.invalid_records,
            "findings": len(findings),
            "high": sum(f.severity == "high" for f in findings),
            "medium": sum(f.severity == "medium" for f in findings),
        },
        "observed_coverage": observed_coverage(loaded.events),
        "config": asdict(config),
        "diagnostics": loaded.diagnostics,
        "diagnostics_truncated": loaded.invalid_records > len(loaded.diagnostics),
        "findings": [finding.as_dict() for finding in findings],
        "interpretation": "Findings identify patterns for investigation. They do not establish account compromise. Missing events and shared addresses can change the result.",
    }


def _escape(value: Any) -> str:
    text = str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    for char in ("\\", "`", "*", "_", "[", "]", "|", "#"):
        text = text.replace(char, "\\" + char)
    return text.replace("\n", " ").replace("\r", " ")


def markdown_report(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        "# Identity log triage", "", f"Input: {_escape(report['input'])}", "",
        f"Analysis complete: {'yes' if report['complete'] else 'no, invalid records were skipped'}.", "",
        "| Measure | Count |", "| --- | ---: |",
        *[f"| {_escape(key.replace('_', ' '))} | {value} |" for key, value in summary.items()],
        "", report["interpretation"], "", "## Observed event coverage", "",
    ]
    coverage = report["observed_coverage"]
    lines.extend([
        "Counts and time ranges describe accepted, deduplicated events only; "
        "they do not establish complete log collection.", "",
        f"Successful logins: {coverage['successes']}  ",
        f"Failed logins: {coverage['failures']}", "",
    ])
    if coverage["first_seen"] is None:
        lines.extend(["No accepted events: no activity window or security conclusion can be established.", ""])
    else:
        lines.extend([
            f"Observed range (UTC): {_escape(coverage['first_seen'])} to {_escape(coverage['last_seen'])}", "",
            "| Provider | First seen (UTC) | Last seen (UTC) | Successes | Failures |",
            "| --- | --- | --- | ---: | ---: |",
        ])
        for row in coverage["providers"]:
            lines.append("| " + " | ".join(_escape(row[field]) for field in (
                "provider", "first_seen", "last_seen", "successes", "failures"
            )) + " |")
        lines.append("")
    lines.extend(["## Findings", ""])
    if not report["findings"]:
        lines.extend(["No configured rule crossed its threshold in the accepted records.", ""])
    for finding in report["findings"]:
        lines.extend([
            f"### {finding['rule_id']}: {finding['title']}", "",
            f"Severity: {finding['severity']}  ", f"Subject: {_escape(finding['subject'])}  ",
            f"Window: {_escape(finding['first_seen'])} to {_escape(finding['last_seen'])}", "",
            finding["explanation"], "", finding["recommendation"], "",
            f"Evidence: {len(finding['evidence'])} of {finding['evidence_count']} events shown.", "",
            "| Time (UTC) | Account | Source | Outcome | Input line | Event ID |",
            "| --- | --- | --- | --- | ---: | --- |",
        ])
        for event in finding["evidence"]:
            lines.append("| " + " | ".join(_escape(event[field]) for field in ("timestamp", "user", "source_ip", "outcome", "source_line", "event_id")) + " |")
        lines.append("")
    if report["diagnostics"]:
        lines.extend(["## Input diagnostics", ""])
        for item in report["diagnostics"]:
            lines.append(f"- Line {item['line']}: {_escape(item['error'])}")
        if report["diagnostics_truncated"]:
            lines.append("- Further diagnostics omitted; see invalid record count above.")
        lines.append("")
    lines.extend(["## Configuration", "", "| Setting | Value |", "| --- | ---: |"])
    lines.extend(f"| {_escape(key)} | {value} |" for key, value in report["config"].items())
    return "\n".join(lines) + "\n"
