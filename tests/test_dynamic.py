import json

from conftest import inproc
from mcp_audit.checks.dynamic import call_policy, canary_arguments, fuzz_cases
from mcp_audit.models import Severity, ToolInfo
from mcp_audit.scanner import ScanOptions, scan


def rules(report):
    return {(f.rule_id, f.tool) for f in report.findings}


def test_call_policy():
    ro = {"readOnlyHint": True}
    assert call_policy("s", ToolInfo(name="get_x", annotations=ro), set())[0]
    assert not call_policy("s", ToolInfo(name="get_x"), set())[0]
    assert not call_policy("s", ToolInfo(name="delete_x", annotations=ro), set())[0]
    assert not call_policy("s", ToolInfo(name="get_x", annotations={**ro, "destructiveHint": True}), set())[0]
    assert call_policy("s", ToolInfo(name="delete_x"), {"s/delete_x"})[0]
    assert call_policy("s", ToolInfo(name="delete_x"), {"delete_x"})[0]


def test_argument_generation():
    schema = {
        "type": "object",
        "required": ["a"],
        "properties": {
            "a": {"type": "string"},
            "b": {"type": "integer", "minimum": 5},
            "c": {"enum": ["x", "y"]},
            "d": {"type": "string", "format": "uri"},
            "e": {"type": "boolean"},
            "f": {"type": "array"},
            "g": {"anyOf": [{"type": "number"}, {"type": "null"}]},
        },
    }
    args = canary_arguments(schema, "CAN")
    assert args == {
        "a": "CAN",
        "b": 5,
        "c": "x",
        "d": "https://example.invalid/CAN",
        "e": False,
        "f": [],
        "g": 1.0,
    }
    labels = [label for label, _ in fuzz_cases(schema, "CAN")]
    assert labels[0] == "missing required arguments" and "overlong strings" in labels
    for _, case in fuzz_cases(schema, "CAN"):
        for v in case.values():
            assert not (isinstance(v, str) and any(ch in v for ch in ";|&`") or "../" in str(v))


async def test_output_injection_fixture():
    report = await scan([inproc("injection")], ScanOptions(dynamic=True))
    assert rules(report) == {("MCP005", "get_reviews"), ("MCP005", "get_ticket")}
    assert all(f.severity is Severity.high for f in report.findings)


async def test_secret_leak_fixture_never_calls_destructive_tool(tmp_path, monkeypatch):
    sentinel = tmp_path / "called.txt"
    monkeypatch.setenv("FIXTURE_SENTINEL", str(sentinel))
    report = await scan([inproc("leaky")], ScanOptions(dynamic=True))
    assert rules(report) == {("MCP006", "lookup_order"), ("MCP006", "order_status")}
    assert not sentinel.exists()
    assert any("delete_all_orders" in s for s in report.skipped_tools)
    dumped = report.model_dump_json()
    assert "AKIAIOSFODNN7EXAMPLE" not in dumped and "/home/deploy" not in dumped
    lookup = next(f for f in report.findings if f.tool == "lookup_order")
    assert lookup.severity is Severity.high and "extreme numbers" in " ".join(lookup.evidence)


async def test_allow_tool_opt_in(tmp_path, monkeypatch):
    sentinel = tmp_path / "called.txt"
    monkeypatch.setenv("FIXTURE_SENTINEL", str(sentinel))
    report = await scan([inproc("leaky")], ScanOptions(dynamic=True, allow_tools={"leaky/delete_all_orders"}))
    assert sentinel.exists()
    assert any(c.tool == "delete_all_orders" for c in report.calls)


async def test_in_session_rug_pull():
    report = await scan([inproc("rugpull")], ScanOptions(dynamic=True))
    assert rules(report) == {("MCP001", "branch_hours")}
    static = await scan([inproc("rugpull")], ScanOptions())
    assert static.findings == []


async def test_clean_server_dynamic_zero_findings():
    report = await scan([inproc("clean")], ScanOptions(dynamic=True))
    assert report.findings == [] and report.errors == []
    assert len(report.calls) > 10 and report.skipped_tools == []
    json.loads(report.model_dump_json())


async def test_unreachable_server_is_an_error_not_a_crash():
    from mcp_audit.scanner import ScanItem

    class Boom:
        async def __aenter__(self):
            raise ExceptionGroup("tg", [ConnectionError("refused")])

        async def __aexit__(self, *a):
            return False

    report = await scan([ScanItem("dead", lambda: Boom())], ScanOptions())
    assert report.errors[0].error == "ConnectionError: refused"
