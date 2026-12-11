import json
from pathlib import Path

import jsonschema
from rich.console import Console

from conftest import inproc
from mcp_audit.models import Report, ScanError
from mcp_audit.reporters import render_table, sarif_json, to_json, to_sarif
from mcp_audit.scanner import ScanOptions, scan

SCHEMA = json.loads((Path(__file__).parent / "schemas" / "sarif-2.1.0.json").read_text(encoding="utf-8"))


async def _report():
    return await scan(
        [inproc(m) for m in ("clean", "poisoned", "overbroad", "rugpull")], ScanOptions(dynamic=True)
    )


async def test_sarif_is_valid_and_complete():
    report = await _report()
    report.findings[0].location, report.findings[0].line = "claude_desktop_config.json", 4
    sarif = json.loads(sarif_json(report))
    jsonschema.validate(sarif, SCHEMA)
    run = sarif["runs"][0]
    assert [r["id"] for r in run["tool"]["driver"]["rules"]] == [f"MCP00{i}" for i in range(1, 7)]
    assert len(run["results"]) == len(report.findings)
    assert {r["ruleId"] for r in run["results"]} == {"MCP001", "MCP002", "MCP003"}
    first = run["results"][0]
    assert first["level"] == "error" and first["locations"][0]["physicalLocation"]["region"]["startLine"] == 4
    assert all(r["partialFingerprints"]["mcpAudit/v1"] for r in run["results"])


def test_sarif_empty_and_errors():
    report = Report(
        version="0", generated_at="2026-01-01T00:00:00+00:00", errors=[ScanError(server="x", error="boom")]
    )
    sarif = to_sarif(report)
    jsonschema.validate(sarif, SCHEMA)
    assert sarif["runs"][0]["invocations"][0]["executionSuccessful"] is False


async def test_json_and_table():
    report = await _report()
    data = json.loads(to_json(report))
    assert data["tool"] == "mcp-audit" and data["dynamic"] is True and data["calls"]
    console = Console(record=True, width=200)
    render_table(report, console)
    text = console.export_text()
    assert "MCP002" in text and "tool call(s)" in text
    console = Console(record=True, width=120)
    render_table(Report(version="0", generated_at="x"), console)
    assert "No findings" in console.export_text()


def test_example_sarif_is_valid():
    example = Path(__file__).parents[1] / "examples" / "mcp-audit.sarif"
    jsonschema.validate(json.loads(example.read_text(encoding="utf-8")), SCHEMA)
