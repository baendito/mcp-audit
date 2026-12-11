"""MCP004 unauth-transport: TLS, authentication, Origin validation and CORS of HTTP/SSE servers."""

from __future__ import annotations

import ipaddress
from collections.abc import Awaitable, Callable
from urllib.parse import urlsplit

import httpx

from ..models import Finding, Severity, Target
from ..rules import rule

EVIL_ORIGIN = "http://evil.mcp-audit.invalid"
INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "mcp-audit", "version": "probe"},
    },
}
HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}


def host_scope(url: str) -> str:
    """loopback | private | public"""
    host = (urlsplit(url).hostname or "").strip("[]").lower()
    if host == "localhost" or host.endswith(".localhost"):
        return "loopback"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return "public"
    if ip.is_loopback:
        return "loopback"
    if ip.is_private or ip.is_link_local:
        return "private"
    return "public"


def _f(severity: Severity, server: str, message: str, evidence: list[str]) -> Finding:
    r = rule("MCP004")
    return Finding(
        rule_id="MCP004",
        severity=severity,
        server=server,
        message=message,
        evidence=evidence,
        remediation=r.remediation,
        reference=r.reference,
    )


async def _probe(client: httpx.AsyncClient, target: Target, origin: str | None) -> httpx.Response | None:
    """Open the endpoint with an optional Origin; read status and headers only, never the stream."""
    headers = dict(HEADERS)
    headers.update(target.headers)
    if origin:
        headers["Origin"] = origin
    url = target.url or ""
    try:
        if target.transport == "sse":
            req = client.build_request("GET", url, headers={**headers, "Accept": "text/event-stream"})
        else:
            req = client.build_request("POST", url, headers=headers, json=INIT)
        resp = await client.send(req, stream=True)
        await resp.aclose()
        sid = resp.headers.get("mcp-session-id")
        if sid and target.transport != "sse":  # do not leave our probe session open on the server
            try:
                await client.delete(url, headers={**target.headers, "mcp-session-id": sid})
            except httpx.HTTPError:
                pass
        return resp
    except httpx.HTTPError:
        return None


async def check_transport(
    target: Target,
    connects_without_auth: Callable[[], Awaitable[bool]],
    client: httpx.AsyncClient | None = None,
) -> list[Finding]:
    if target.transport == "stdio" or not target.url:
        return []
    findings: list[Finding] = []
    scope = host_scope(target.url)
    url = target.url

    # 1. TLS
    if urlsplit(url).scheme == "http" and scope != "loopback":
        sev = Severity.high if scope == "public" else Severity.medium
        findings.append(
            _f(
                sev,
                target.name,
                "MCP traffic is not encrypted (http:// on a non-local host)",
                [f"url {url}", f"host scope: {scope}"],
            )
        )

    # 2. Authentication: does the server answer initialize + tools/list with no credentials at all?
    if await connects_without_auth():
        if target.headers:
            findings.append(
                _f(
                    Severity.high,
                    target.name,
                    "Server accepts clients without the configured credentials",
                    ["initialize + tools/list succeeded with all configured headers removed"],
                )
            )
        else:
            sev = Severity.low if scope == "loopback" else Severity.high
            findings.append(
                _f(
                    sev,
                    target.name,
                    "Server answers without any authentication",
                    [
                        "initialize + tools/list succeeded with no Authorization header",
                        f"host scope: {scope}",
                    ],
                )
            )

    own = client is None
    client = client or httpx.AsyncClient(timeout=10, follow_redirects=False)
    try:
        # 3. Origin validation (DNS rebinding): the spec says servers MUST validate Origin.
        resp = await _probe(client, target, EVIL_ORIGIN)
        if resp is not None and 200 <= resp.status_code < 300:
            sev = Severity.medium
            findings.append(
                _f(
                    sev,
                    target.name,
                    "Server does not validate the Origin header (DNS rebinding)",
                    [f"request with Origin: {EVIL_ORIGIN} -> HTTP {resp.status_code}"],
                )
            )
        # 4. CORS
        ev: list[str] = []
        creds = False
        try:
            pre = await client.options(
                url,
                headers={
                    "Origin": EVIL_ORIGIN,
                    "Access-Control-Request-Method": "POST",
                    "Access-Control-Request-Headers": "content-type",
                },
            )
            responses = [("preflight", pre)] + ([("request", resp)] if resp is not None else [])
        except httpx.HTTPError:
            responses = [("request", resp)] if resp is not None else []
        for label, r in responses:
            acao = r.headers.get("access-control-allow-origin")
            if acao and (acao.strip() == "*" or acao.strip() == EVIL_ORIGIN):
                ev.append(f"{label}: Access-Control-Allow-Origin: {acao}")
                creds = creds or r.headers.get("access-control-allow-credentials", "").lower() == "true"
        if ev:
            sev = Severity.high if creds else Severity.medium
            findings.append(
                _f(
                    sev,
                    target.name,
                    "Permissive CORS lets any website talk to the server",
                    ev + (["Access-Control-Allow-Credentials: true"] if creds else []),
                )
            )
    finally:
        if own:
            await client.aclose()
    return findings
