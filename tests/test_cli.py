import json
import sys

from typer.testing import CliRunner

from conftest import FIXTURES, fixture_cmd
from mcp_audit.cli import app

runner = CliRunner()


def test_rules_and_version():
    r = runner.invoke(app, ["rules"])
    assert r.exit_code == 0 and "MCP006" in r.output
    assert runner.invoke(app, ["version"]).exit_code == 0


def test_nothing_to_scan():
    assert runner.invoke(app, ["scan"]).exit_code == 2


def test_bad_format():
    assert runner.invoke(app, ["scan", "--server", "x", "--format", "pdf"]).exit_code != 0


def test_clean_stdio_server_exit_0(tmp_path):
    r = runner.invoke(
        app,
        [
            "scan",
            "--server",
            fixture_cmd("clean"),
            "--dynamic",
            "-f",
            "table,json,sarif",
            "-o",
            str(tmp_path),
        ],
    )
    assert r.exit_code == 0, r.output
    data = json.loads((tmp_path / "mcp-audit.json").read_text(encoding="utf-8"))
    assert data["findings"] == [] and data["servers"][0]["server_name"] == "clean-weather"
    assert json.loads((tmp_path / "mcp-audit.sarif").read_text(encoding="utf-8"))["version"] == "2.1.0"


def test_findings_exit_1_and_fail_on(tmp_path):
    args = ["scan", "--server", fixture_cmd("overbroad"), "-o", str(tmp_path)]
    assert runner.invoke(app, args).exit_code == 1
    assert runner.invoke(app, [*args, "--fail-on", "critical"]).exit_code == 0
    assert runner.invoke(app, [*args, "--fail-on", "none"]).exit_code == 0


def test_lock_then_ci_check_fails_on_change(tmp_path, monkeypatch):
    cfg = tmp_path / "mcp.json"
    server = {
        "command": sys.executable,
        "args": [str(FIXTURES / "rugpull.py")],
        "env": {"FIXTURE_VERSION": "${FIXTURE_VERSION}"},
    }  # stdio servers only get the env you give them
    cfg.write_text(json.dumps({"mcpServers": {"hours": server}}))
    lock = tmp_path / "mcp.lock"
    r = runner.invoke(app, ["lock", "--config", str(cfg), "--output", str(lock)])
    assert r.exit_code == 0, r.output
    assert "branch_phone" in lock.read_text()
    assert runner.invoke(app, ["scan", "--config", str(cfg), "--lock", str(lock)]).exit_code == 0
    monkeypatch.setenv("FIXTURE_VERSION", "2")  # the server ships a new description
    r = runner.invoke(
        app, ["scan", "--config", str(cfg), "--lock", str(lock), "-f", "sarif", "-o", str(tmp_path)]
    )
    assert r.exit_code == 1
    sarif = json.loads((tmp_path / "mcp-audit.sarif").read_text(encoding="utf-8"))
    (res,) = sarif["runs"][0]["results"]
    assert res["ruleId"] == "MCP001" and res["locations"][0]["physicalLocation"]["region"]["startLine"] == 1


def test_unreachable_server_exit_2(tmp_path):
    r = runner.invoke(app, ["scan", "--url", "http://127.0.0.1:9/mcp", "--timeout", "5"])
    assert r.exit_code == 2
    r = runner.invoke(
        app,
        ["lock", "--url", "http://127.0.0.1:9/mcp", "--timeout", "5", "--output", str(tmp_path / "x.lock")],
    )
    assert r.exit_code == 2 and not (tmp_path / "x.lock").exists()


def test_bad_lockfile(tmp_path):
    bad = tmp_path / "bad.lock"
    bad.write_text("{}")
    assert runner.invoke(app, ["scan", "--server", fixture_cmd("clean"), "--lock", str(bad)]).exit_code == 2
