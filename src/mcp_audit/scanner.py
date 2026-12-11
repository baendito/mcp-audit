"""Orchestration: connect to every target, snapshot tools, run the checks and build the report."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import UTC, datetime

from . import __version__
from .checks.dynamic import DynamicOptions, run_dynamic
from .checks.static import overbroad_scope, tool_poisoning
from .checks.transport import check_transport
from .client import ClientFactory, client_factory, list_all_tools, snapshot
from .lockfile import compare_lock, compare_snapshots
from .models import Finding, Report, ScanError, ServerSnapshot, Target


@dataclass
class ScanItem:
    """A server to scan. ``factory`` opens an MCP client; ``target`` is None for in-process tests."""

    name: str
    factory: ClientFactory
    target: Target | None = None
    noauth_factory: ClientFactory | None = None


@dataclass
class ScanOptions:
    dynamic: bool = False
    lock: dict | None = None
    allow_tools: set[str] = field(default_factory=set)
    timeout: float = 60.0
    call_timeout: float = 20.0


def items_from_targets(
    targets: list[Target], *, timeout: float = 60.0, verbose: bool = False
) -> list[ScanItem]:
    return [
        ScanItem(
            t.name,
            client_factory(t, timeout=timeout, verbose=verbose),
            t,
            client_factory(t, headers={}, timeout=timeout) if t.transport != "stdio" else None,
        )
        for t in targets
    ]


async def _connects(factory: ClientFactory, timeout: float) -> bool:
    try:
        async with asyncio.timeout(timeout):
            async with factory() as client:
                await list_all_tools(client)
        return True
    except Exception:
        return False


async def _scan_one(item: ScanItem, opts: ScanOptions, report: Report) -> ServerSnapshot | None:
    findings: list[Finding] = []
    try:
        async with asyncio.timeout(opts.timeout * (4 if opts.dynamic else 1)):
            async with item.factory() as client:
                snap = await snapshot(client, item.name)
                if opts.dynamic:
                    dyn, calls, skipped = await run_dynamic(
                        client,
                        item.name,
                        snap.tools,
                        DynamicOptions(allow_tools=opts.allow_tools, call_timeout=opts.call_timeout),
                    )
                    findings += dyn
                    report.calls += calls
                    report.skipped_tools += skipped
                    if calls:  # a rug pull may only show after the tools have been used
                        findings += compare_snapshots(snap.tools, await list_all_tools(client), item.name)
    except Exception as exc:
        report.errors.append(ScanError(server=item.name, error=describe_error(exc)[:500]))
        return None
    if opts.dynamic and item.target is not None and item.noauth_factory is not None:
        noauth = item.noauth_factory
        findings += await check_transport(item.target, lambda: _connects(noauth, opts.timeout))
    report.findings += findings
    return snap


async def scan(items: list[ScanItem], opts: ScanOptions) -> Report:
    report = Report(
        version=__version__,
        generated_at=datetime.now(UTC).isoformat(timespec="seconds"),
        dynamic=opts.dynamic,
    )
    report.targets = [
        {
            "name": i.name,
            "transport": i.target.transport if i.target else "inproc",
            "endpoint": i.target.describe() if i.target else "in-process",
        }
        for i in items
    ]
    for item in items:  # sequential on purpose: predictable load on the servers under test
        snap = await _scan_one(item, opts, report)
        if snap is not None:
            report.servers.append(snap)
    report.findings += tool_poisoning(report.servers)
    report.findings += overbroad_scope(report.servers)
    if opts.lock is not None:
        report.findings += compare_lock(opts.lock, report.servers)
    by_name = {i.name: i.target for i in items if i.target}
    for f in report.findings:
        t = by_name.get(f.server)
        if t is not None and t.source:
            f.location, f.line = t.source, t.source_line
    report.findings = _dedupe(report.findings)
    report.findings.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.server, f.tool or ""))
    return report


def describe_error(exc: BaseException) -> str:
    """Readable message for the leaf exceptions of (nested) exception groups."""
    subs = getattr(exc, "exceptions", None)
    if subs:
        return "; ".join(describe_error(e) for e in subs)
    if isinstance(exc, TimeoutError):
        return "TimeoutError: no answer in time (is the server command/URL right?)"
    return f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: dict[str, Finding] = {}
    for f in findings:
        seen.setdefault(f.key(), f)
    return list(seen.values())
