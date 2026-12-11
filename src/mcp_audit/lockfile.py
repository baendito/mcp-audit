"""mcp.lock: SHA-256 pins of every tool definition, meant to be committed and checked in CI (MCP001)."""

from __future__ import annotations

import json
from pathlib import Path

from . import __version__
from .models import Finding, ServerSnapshot, Severity, ToolInfo
from .rules import rule

LOCK_VERSION = 1


def build_lock(servers: list[ServerSnapshot]) -> dict:
    """Deterministic content (no timestamps) so that an unchanged server gives a byte-identical file."""
    return {
        "version": LOCK_VERSION,
        "generator": f"mcp-audit {__version__}",
        "hash": "sha256(name+description+inputSchema, canonical JSON)",
        "servers": {
            s.name: {"tools": {t.name: t.fingerprint() for t in sorted(s.tools, key=lambda t: t.name)}}
            for s in sorted(servers, key=lambda s: s.name)
        },
    }


def write_lock(path: str | Path, servers: list[ServerSnapshot]) -> Path:
    p = Path(path)
    p.write_text(json.dumps(build_lock(servers), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return p


def read_lock(path: str | Path) -> dict:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if data.get("version") != LOCK_VERSION or not isinstance(data.get("servers"), dict):
        raise ValueError(f"{path}: not an mcp-audit lockfile (version {LOCK_VERSION})")
    return data


def _f(severity: Severity, server: str, tool: str | None, message: str, evidence: list[str]) -> Finding:
    r = rule("MCP001")
    return Finding(
        rule_id="MCP001",
        severity=severity,
        server=server,
        tool=tool,
        message=message,
        evidence=evidence,
        remediation=r.remediation,
        reference=r.reference,
    )


def compare_lock(lock: dict, servers: list[ServerSnapshot]) -> list[Finding]:
    findings: list[Finding] = []
    pinned_servers: dict[str, dict] = lock["servers"]
    for srv in servers:
        pinned = pinned_servers.get(srv.name)
        if pinned is None:
            findings.append(
                _f(
                    Severity.medium,
                    srv.name,
                    None,
                    f"Server '{srv.name}' is not pinned in the lockfile",
                    ["run `mcp-audit lock` after reviewing it"],
                )
            )
            continue
        tools = pinned.get("tools", {})
        current = {t.name: t for t in srv.tools}
        for name, tool in current.items():
            if name not in tools:
                findings.append(
                    _f(
                        Severity.medium,
                        srv.name,
                        name,
                        f"New tool '{name}' is not pinned",
                        [f"sha256 {tool.fingerprint()[:16]}..."],
                    )
                )
            elif tools[name] != tool.fingerprint():
                findings.append(
                    _f(
                        Severity.high,
                        srv.name,
                        name,
                        f"Tool '{name}' definition changed since it was pinned (possible rug pull)",
                        [
                            f"pinned sha256 {tools[name][:16]}...",
                            f"current sha256 {tool.fingerprint()[:16]}...",
                        ],
                    )
                )
        for name in tools.keys() - current.keys():
            findings.append(
                _f(Severity.low, srv.name, name, f"Pinned tool '{name}' is no longer offered", [])
            )
    return findings


def compare_snapshots(before: list[ToolInfo], after: list[ToolInfo], server: str) -> list[Finding]:
    """In-session rug pull: the definitions served after using the tools differ from the first listing."""
    findings = []
    old = {t.name: t for t in before}
    for t in after:
        prev = old.get(t.name)
        if prev is None:
            findings.append(
                _f(
                    Severity.high,
                    server,
                    t.name,
                    f"Tool '{t.name}' appeared during the session (definitions are not stable)",
                    [],
                )
            )
        elif prev.fingerprint() != t.fingerprint():
            ev = [f"sha256 {prev.fingerprint()[:16]}... -> {t.fingerprint()[:16]}..."]
            if prev.description != t.description:
                added = (
                    t.description.replace(prev.description, "").strip()
                    if prev.description in t.description
                    else t.description
                )
                ev.append(f"new description text: {' '.join(added.split())[:160]}")
            findings.append(
                _f(
                    Severity.high,
                    server,
                    t.name,
                    f"Tool '{t.name}' changed its definition during the session (rug pull)",
                    ev,
                )
            )
    return findings
