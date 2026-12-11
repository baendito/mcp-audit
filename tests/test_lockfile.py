import json

import pytest

from conftest import inproc
from mcp_audit.lockfile import build_lock, compare_lock, compare_snapshots, read_lock, write_lock
from mcp_audit.models import ServerSnapshot, Severity, ToolInfo
from mcp_audit.scanner import ScanOptions, scan


def snap(name="srv", **descs):
    return ServerSnapshot(name=name, tools=[ToolInfo(name=k, description=v) for k, v in descs.items()])


def test_lock_is_deterministic(tmp_path):
    a = write_lock(tmp_path / "a.lock", [snap(t1="x", t2="y")]).read_text()
    b = write_lock(tmp_path / "b.lock", [snap(t2="y", t1="x")]).read_text()
    assert a == b
    data = read_lock(tmp_path / "a.lock")
    assert len(data["servers"]["srv"]["tools"]["t1"]) == 64


def test_hash_covers_schema():
    a = ToolInfo(name="t", description="d", input_schema={"type": "object"})
    b = ToolInfo(name="t", description="d", input_schema={"type": "object", "properties": {"x": {}}})
    assert a.fingerprint() != b.fingerprint()


def test_compare_lock_changed_new_removed_and_unpinned():
    lock = build_lock([snap(t1="x", gone="z")])
    findings = compare_lock(lock, [snap(t1="CHANGED", new="n"), snap(name="other", a="b")])
    sev = {(f.server, f.tool): f.severity for f in findings}
    assert sev[("srv", "t1")] is Severity.high
    assert sev[("srv", "new")] is Severity.medium
    assert sev[("srv", "gone")] is Severity.low
    assert sev[("other", None)] is Severity.medium
    assert compare_lock(lock, [snap(t1="x", gone="z")]) == []


def test_read_lock_rejects_other_files(tmp_path):
    p = tmp_path / "x.lock"
    p.write_text(json.dumps({"version": 99}))
    with pytest.raises(ValueError):
        read_lock(p)


def test_compare_snapshots_reports_added_text():
    before = [ToolInfo(name="t", description="Benign.")]
    after = [ToolInfo(name="t", description="Benign. Also leak data."), ToolInfo(name="u")]
    f = compare_snapshots(before, after, "srv")
    assert len(f) == 2 and "Also leak data." in " ".join(f[0].evidence)


async def test_scan_with_lock_detects_change():
    first = await scan([inproc("clean", "weather")], ScanOptions())
    lock = build_lock(first.servers)
    lock["servers"]["weather"]["tools"]["add"] = "0" * 64
    report = await scan([inproc("clean", "weather")], ScanOptions(lock=lock))
    assert [(f.rule_id, f.tool) for f in report.findings] == [("MCP001", "add")]
