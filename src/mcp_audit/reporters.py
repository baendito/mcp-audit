"""Reporters: rich table (terminal), JSON and SARIF 2.1.0."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from rich.console import Console
from rich.table import Table

from .models import Report, Severity
from .rules import RULES

SEV_STYLE = {
    Severity.critical: "bold white on red",
    Severity.high: "bold red",
    Severity.medium: "yellow",
    Severity.low: "cyan",
    Severity.info: "dim",
}
SARIF_LEVEL = {
    Severity.critical: "error",
    Severity.high: "error",
    Severity.medium: "warning",
    Severity.low: "note",
    Severity.info: "note",
}
# GitHub code scanning reads `security-severity` (0-10) to bucket alerts.
SECURITY_SEVERITY = {
    Severity.critical: "9.5",
    Severity.high: "8.0",
    Severity.medium: "5.5",
    Severity.low: "3.0",
    Severity.info: "1.0",
}
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/baendito/mcp-audit"


def render_table(report: Report, console: Console | None = None) -> None:
    console = console or Console()
    tools = sum(len(s.tools) for s in report.servers)
    mode = "static + dynamic" if report.dynamic else "static"
    console.print(
        f"[bold]mcp-audit {report.version}[/bold] | {len(report.servers)} server(s), {tools} tool(s) | {mode}"
    )
    for e in report.errors:
        console.print(f"[red]error[/red] {e.server}: {e.error}")
    if not report.findings:
        console.print("[green]No findings.[/green]")
    else:
        table = Table(show_lines=True)
        for col in ("Severity", "Rule", "Server / tool", "Finding", "Evidence"):
            table.add_column(col, overflow="fold")
        for f in report.findings:
            where = f.server + (f"/{f.tool}" if f.tool else "")
            ev = "\n".join(f"- {e}" for e in f.evidence[:4]) + (
                f"\n(+{len(f.evidence) - 4} more)" if len(f.evidence) > 4 else ""
            )
            table.add_row(
                f"[{SEV_STYLE[f.severity]}]{f.severity.value}[/]",
                f"{f.rule_id}\n{RULES[f.rule_id].name}",
                where,
                f.message,
                ev,
            )
        console.print(table)
    if report.dynamic:
        console.print(
            f"dynamic: {len(report.calls)} tool call(s); {len(report.skipped_tools)} tool(s) not called "
            "(not read-only; use --allow-tool to include them)"
        )


def to_json(report: Report) -> str:
    return report.model_dump_json(indent=2)


def _fingerprint(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:32]


def to_sarif(report: Report) -> dict[str, Any]:
    rules = []
    index = {}
    for i, r in enumerate(RULES.values()):
        index[r.id] = i
        rules.append(
            {
                "id": r.id,
                "name": r.name,
                "shortDescription": {"text": r.title},
                "fullDescription": {"text": f"{r.title}. ({r.kind} check)"},
                "help": {
                    "text": r.remediation,
                    "markdown": f"**Remediation:** {r.remediation}\n\n[Reference]({r.reference})",
                },
                "helpUri": r.reference,
                "defaultConfiguration": {"level": SARIF_LEVEL[r.default_severity]},
                "properties": {
                    "tags": ["security", "mcp", r.kind],
                    "security-severity": SECURITY_SEVERITY[r.default_severity],
                },
            }
        )
    results = []
    for f in report.findings:
        logical = [{"name": f.server, "kind": "module", "fullyQualifiedName": f.server}]
        if f.tool:
            logical.append({"name": f.tool, "kind": "function", "fullyQualifiedName": f"{f.server}/{f.tool}"})
        location: dict[str, Any] = {"logicalLocations": logical}
        if f.location:
            phys: dict[str, Any] = {"artifactLocation": {"uri": f.location}}
            if f.line:
                phys["region"] = {"startLine": f.line}
            location["physicalLocation"] = phys
        text = f.message + (" — " + "; ".join(f.evidence) if f.evidence else "")
        results.append(
            {
                "ruleId": f.rule_id,
                "ruleIndex": index[f.rule_id],
                "level": SARIF_LEVEL[f.severity],
                "message": {"text": text},
                "locations": [location],
                "partialFingerprints": {
                    "mcpAudit/v1": _fingerprint(f.rule_id, f.server, f.tool or "", f.message)
                },
                "properties": {
                    "severity": f.severity.value,
                    "security-severity": SECURITY_SEVERITY[f.severity],
                    "evidence": f.evidence,
                    "remediation": f.remediation,
                },
            }
        )
    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "mcp-audit",
                "version": report.version,
                "informationUri": INFO_URI,
                "rules": rules,
            }
        },
        "results": results,
        "invocations": [
            {
                "executionSuccessful": not report.errors,
                "endTimeUtc": report.generated_at.replace("+00:00", "Z"),
                "toolExecutionNotifications": [
                    {"level": "error", "message": {"text": f"{e.server}: {e.error}"}} for e in report.errors
                ],
            }
        ],
        "properties": {
            "dynamic": report.dynamic,
            "servers": [{"name": s.name, "tools": len(s.tools)} for s in report.servers],
        },
    }
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [run]}


def sarif_json(report: Report) -> str:
    return json.dumps(to_sarif(report), indent=2, ensure_ascii=False)
