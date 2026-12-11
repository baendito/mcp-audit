"""Command line: `mcp-audit scan | lock | rules`."""

from __future__ import annotations

import asyncio
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from . import __version__
from .lockfile import read_lock, write_lock
from .models import Severity, Target
from .reporters import render_table, sarif_json, to_json
from .rules import RULES
from .scanner import ScanOptions, items_from_targets, scan
from .targets import ConfigError, from_command, from_config, from_url

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Static + dynamic security scanner for MCP servers (SARIF output).",
)
err = Console(stderr=True)
out = Console()

FAIL_LEVELS = ["none", "info", "low", "medium", "high", "critical"]

CONFIG_OPT = typer.Option(
    None, "--config", "-c", help="MCP client config (Claude Desktop / Cursor / VS Code)."
)
SERVER_OPT = typer.Option(None, "--server", "-s", help='Command of a stdio server, e.g. "python srv.py".')
URL_OPT = typer.Option(
    None, "--url", "-u", help="Streamable HTTP (or SSE, if the path ends in /sse) endpoint."
)
HEADER_OPT = typer.Option(None, "--header", "-H", help='Header for --url targets, "Name: value".')


def _targets(
    config: list[Path] | None, server: list[str] | None, url: list[str] | None, header: list[str] | None
) -> list[Target]:
    headers = {}
    for h in header or []:
        if ":" not in h:
            raise typer.BadParameter(f"header must be 'Name: value': {h}")
        k, v = h.split(":", 1)
        headers[k.strip()] = v.strip()
    try:
        targets: list[Target] = []
        for c in config or []:
            targets += from_config(c)
        targets += [from_command(s) for s in server or []]
        targets += [from_url(u, headers=headers) for u in url or []]
    except ConfigError as exc:
        err.print(f"[red]{exc}[/red]")
        raise typer.Exit(2) from exc
    if not targets:
        err.print("[red]Nothing to scan: pass --config, --server or --url.[/red]")
        raise typer.Exit(2)
    names = [t.name for t in targets]
    for i, t in enumerate(targets):  # unique names, they key the lockfile
        if names.count(t.name) > 1:
            t.name = f"{t.name}-{names[: i + 1].count(t.name)}"
    return targets


@app.command("scan")
def scan_cmd(
    config: list[Path] | None = CONFIG_OPT,
    server: list[str] | None = SERVER_OPT,
    url: list[str] | None = URL_OPT,
    header: list[str] | None = HEADER_OPT,
    dynamic: bool = typer.Option(
        False,
        "--dynamic",
        help="Also run checks that connect and call tools (MCP004-006 and in-session rug pull).",
    ),
    allow_tool: list[str] | None = typer.Option(
        None,
        "--allow-tool",
        help="Let dynamic checks call this tool even if it is not read-only ('tool' or 'server/tool').",
    ),
    lock: Path | None = typer.Option(
        None, "--lock", "-l", help="Compare tool hashes with this mcp.lock (MCP001)."
    ),
    fmt: str = typer.Option("table", "--format", "-f", help="Comma list of: table, json, sarif."),
    out_dir: Path = typer.Option(Path("out"), "--out", "-o", help="Directory for json/sarif files."),
    fail_on: str = typer.Option(
        "high", "--fail-on", help=f"Exit 1 if a finding is at least: {', '.join(FAIL_LEVELS)}."
    ),
    timeout: float = typer.Option(60.0, "--timeout", help="Seconds to connect and list tools, per server."),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Show the stderr of stdio servers."),
) -> None:
    """Scan MCP servers. Exit codes: 0 clean, 1 findings at --fail-on or above, 2 scan error."""
    formats = {f.strip().lower() for f in fmt.split(",") if f.strip()}
    if bad := formats - {"table", "json", "sarif"}:
        raise typer.BadParameter(f"unknown format(s): {', '.join(sorted(bad))}")
    if fail_on not in FAIL_LEVELS:
        raise typer.BadParameter(f"--fail-on must be one of {', '.join(FAIL_LEVELS)}")
    targets = _targets(config, server, url, header)
    lock_data = None
    if lock is not None:
        try:
            lock_data = read_lock(lock)
        except (OSError, ValueError) as exc:
            err.print(f"[red]cannot read lockfile: {exc}[/red]")
            raise typer.Exit(2) from exc
    opts = ScanOptions(dynamic=dynamic, lock=lock_data, allow_tools=set(allow_tool or []), timeout=timeout)
    report = asyncio.run(scan(items_from_targets(targets, timeout=timeout, verbose=verbose), opts))

    if "table" in formats:
        render_table(report, out)
    if formats & {"json", "sarif"}:
        out_dir.mkdir(parents=True, exist_ok=True)
        if "json" in formats:
            (out_dir / "mcp-audit.json").write_text(to_json(report) + "\n", encoding="utf-8")
            err.print(f"wrote {out_dir / 'mcp-audit.json'}")
        if "sarif" in formats:
            (out_dir / "mcp-audit.sarif").write_text(sarif_json(report) + "\n", encoding="utf-8")
            err.print(f"wrote {out_dir / 'mcp-audit.sarif'}")

    if report.errors:
        raise typer.Exit(2)
    if fail_on != "none" and any(f.severity.at_least(Severity(fail_on)) for f in report.findings):
        raise typer.Exit(1)


@app.command("lock")
def lock_cmd(
    config: list[Path] | None = CONFIG_OPT,
    server: list[str] | None = SERVER_OPT,
    url: list[str] | None = URL_OPT,
    header: list[str] | None = HEADER_OPT,
    output: Path = typer.Option(Path("mcp.lock"), "--output", "-o", help="Lockfile to write."),
    timeout: float = typer.Option(60.0, "--timeout"),
) -> None:
    """Pin the SHA-256 of every tool (name + description + input schema) into mcp.lock."""
    targets = _targets(config, server, url, header)
    report = asyncio.run(scan(items_from_targets(targets, timeout=timeout), ScanOptions(timeout=timeout)))
    for e in report.errors:
        err.print(f"[red]error[/red] {e.server}: {e.error}")
    if report.errors:
        err.print("[red]lockfile not written: every server must answer.[/red]")
        raise typer.Exit(2)
    write_lock(output, report.servers)
    tools = sum(len(s.tools) for s in report.servers)
    err.print(f"pinned {tools} tool(s) from {len(report.servers)} server(s) in {output}")
    if report.findings:
        err.print(
            f"[yellow]note: {len(report.findings)} static finding(s) — review them before trusting this lock "
            "(`mcp-audit scan`).[/yellow]"
        )


@app.command("rules")
def rules_cmd() -> None:
    """List the checks."""
    table = Table()
    for col in ("ID", "Name", "Type", "Detects"):
        table.add_column(col)
    for r in RULES.values():
        table.add_row(r.id, r.name, r.kind, r.title)
    out.print(table)


@app.command("version")
def version_cmd() -> None:
    """Print the version."""
    out.print(__version__)
