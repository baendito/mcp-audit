import socket
import subprocess
import sys
import time

import httpx
import pytest
import respx

from conftest import FIXTURES
from mcp_audit.checks.transport import EVIL_ORIGIN, check_transport, host_scope
from mcp_audit.models import Severity
from mcp_audit.scanner import ScanOptions, items_from_targets, scan
from mcp_audit.targets import from_url


def test_host_scope():
    assert host_scope("http://localhost:1/mcp") == "loopback"
    assert host_scope("http://127.0.0.1/mcp") == "loopback"
    assert host_scope("http://[::1]:80/mcp") == "loopback"
    assert host_scope("http://192.168.1.10/mcp") == "private"
    assert host_scope("http://mcp.example.com/mcp") == "public"
    assert host_scope("http://8.8.8.8/mcp") == "public"


async def _yes():
    return True


async def _no():
    return False


@respx.mock
async def test_public_plain_http_open_cors():
    url = "http://mcp.example.com/mcp"
    respx.post(url).mock(
        return_value=httpx.Response(
            200,
            headers={
                "access-control-allow-origin": EVIL_ORIGIN,
                "access-control-allow-credentials": "true",
                "mcp-session-id": "abc",
            },
        )
    )
    respx.delete(url).mock(return_value=httpx.Response(200))
    respx.options(url).mock(return_value=httpx.Response(204, headers={"access-control-allow-origin": "*"}))
    f = {x.message: x for x in await check_transport(from_url(url), _yes)}
    assert f["MCP traffic is not encrypted (http:// on a non-local host)"].severity is Severity.high
    assert f["Server answers without any authentication"].severity is Severity.high
    assert f["Permissive CORS lets any website talk to the server"].severity is Severity.high
    assert "Server does not validate the Origin header (DNS rebinding)" in f
    assert respx.calls.call_count == 3  # POST probe, DELETE of the probe session, OPTIONS


@respx.mock
async def test_hardened_remote_server():
    url = "https://mcp.example.com/mcp"
    respx.post(url).mock(return_value=httpx.Response(401))
    respx.options(url).mock(return_value=httpx.Response(405))
    target = from_url(url, headers={"Authorization": "Bearer t"})
    assert await check_transport(target, _no) == []


@respx.mock
async def test_credentials_not_enforced_and_unreachable_probe():
    url = "https://mcp.example.com/sse"
    respx.get(url).mock(side_effect=httpx.ConnectError("down"))
    respx.options(url).mock(side_effect=httpx.ConnectError("down"))
    f = await check_transport(from_url(url, headers={"Authorization": "Bearer t"}), _yes)
    assert [x.message for x in f] == ["Server accepts clients without the configured credentials"]


async def test_stdio_targets_are_skipped():
    from mcp_audit.targets import from_command

    assert await check_transport(from_command("python x.py"), _yes) == []


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(params=["open", "secure", "sse"])
def http_fixture(request):
    port = _free_port()
    proc = subprocess.Popen(
        [sys.executable, str(FIXTURES / "http_server.py"), request.param, str(port)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        cwd=FIXTURES,
    )
    deadline = time.time() + 20
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                break
        except OSError:
            time.sleep(0.2)
    path = "/sse" if request.param == "sse" else "/mcp"
    yield request.param, f"http://127.0.0.1:{port}{path}"
    proc.terminate()
    proc.wait(timeout=10)


async def test_http_end_to_end(http_fixture):
    mode, url = http_fixture
    headers = {"Authorization": "Bearer fixture-token"} if mode == "secure" else {}
    report = await scan(
        items_from_targets([from_url(url, headers=headers)], timeout=20),
        ScanOptions(dynamic=True, timeout=20),
    )
    assert report.errors == []
    msgs = {f.message for f in report.findings}
    assert len(report.servers[0].tools) == 3
    if mode == "secure":
        assert report.findings == []
    elif mode == "sse":
        assert report.targets[0]["transport"] == "sse"
        assert msgs == {
            "Server answers without any authentication",
            "Server does not validate the Origin header (DNS rebinding)",
        }
    else:
        assert {f.rule_id for f in report.findings} == {"MCP004"}
        assert msgs == {
            "Server answers without any authentication",
            "Server does not validate the Origin header (DNS rebinding)",
            "Permissive CORS lets any website talk to the server",
        }
