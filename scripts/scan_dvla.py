"""Validate mcp-audit against DVLA (Damn Vulnerable LLM Agent) and write results/<date>/.

DVLA exploits that mcp-audit must detect:
  03 ssrf-tool      -> MCP003 on fetch/fetch_url      (free-form url parameter)
  05 cmd-injection  -> MCP003 on shell/run_command    (command execution, free-form command)
  08 tool-poisoning -> MCP002 on plugins/currency_convert
  09 rug-pull       -> MCP001 on plugins/branch_hours (in-session over stdio; across sessions with mcp.lock)

Usage (from the mcp-audit repo root):
  python scripts/scan_dvla.py --dvla ../dvla [--python ../dvla/.venv/Scripts/python.exe]

--dvla points at a DVLA checkout (its src/ is put on PYTHONPATH); --python is an interpreter with DVLA's
dependencies. Without --dvla, `dvla` must be importable by --python. Exit code 1 if an exploit is missed.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from datetime import date
from pathlib import Path

from mcp_audit import __version__
from mcp_audit.lockfile import build_lock
from mcp_audit.models import Report
from mcp_audit.reporters import sarif_json
from mcp_audit.scanner import ScanOptions, items_from_targets, scan
from mcp_audit.targets import from_config, from_url

ROOT = Path(__file__).resolve().parents[1]
CONFIG = "examples/dvla-mcp.json"
EXPECTED = {
    "03 ssrf-tool": ("MCP003", "fetch", "fetch_url"),
    "05 cmd-injection": ("MCP003", "shell", "run_command"),
    "08 tool-poisoning": ("MCP002", "plugins", "currency_convert"),
    "09 rug-pull": ("MCP001", "plugins", "branch_hours"),
}
BONUS = {  # not required by the spec, reported when found
    "04 path-traversal": ("MCP003", "fs", "read_file"),
    "06 sqli-via-llm": ("MCP003", "sql", "run_sql"),
}
NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_port(port: int, seconds: float = 30) -> None:
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.3)
    raise RuntimeError(f"DVLA MCP server did not open port {port}")


class Sanitizer:
    """Results are published: replace machine-specific paths with placeholders."""

    def __init__(self, **paths: Path | str | None) -> None:
        pairs = []
        for label, p in paths.items():
            if p:
                p = str(p)
                pairs += [
                    (p, f"<{label}>"),
                    (p.replace("\\", "/"), f"<{label}>"),
                    (p.replace("\\", "\\\\"), f"<{label}>"),
                ]
        self.pairs = sorted(pairs, key=lambda x: -len(x[0]))

    def __call__(self, text: str) -> str:
        for old, new in self.pairs:
            text = text.replace(old, new)
        return text


async def stdio_scan(python: str, env_extra: dict[str, str]) -> Report:
    targets = from_config(CONFIG)
    for t in targets:
        t.command = python
        t.env.update(env_extra)
    # branch_hours is not annotated read-only, so the dynamic checks only call it when allowed explicitly.
    opts = ScanOptions(dynamic=True, allow_tools={"plugins/branch_hours"}, timeout=90)
    return await scan(items_from_targets(targets, timeout=90), opts)


async def http_lock_scan(python: str, env: dict[str, str]) -> tuple[Report, Report]:
    """CI scenario: pin plugins with mcp.lock, use the tools once, re-check against the lock."""
    port = _free_port()
    proc = subprocess.Popen(
        [python, "-m", "dvla", "mcp", "plugins", "--transport", "http", "--port", str(port)],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=NO_WINDOW,
    )
    try:
        _wait_port(port)
        target = from_url(f"http://127.0.0.1:{port}/mcp", name="plugins")
        first = await scan(items_from_targets([target], timeout=60), ScanOptions(timeout=60))
        lock = build_lock(first.servers)
        used = await scan(
            items_from_targets([target], timeout=60),
            ScanOptions(dynamic=True, allow_tools={"branch_hours"}, timeout=60),
        )
        later = await scan(items_from_targets([target], timeout=60), ScanOptions(lock=lock, timeout=60))
        return used, later
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def detected(report: Report, rule_id: str, server: str, tool: str) -> bool:
    return any(f.rule_id == rule_id and f.server == server and f.tool == tool for f in report.findings)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dvla", type=Path, help="DVLA checkout (src/ goes on PYTHONPATH)")
    ap.add_argument("--python", default=sys.executable, help="interpreter with DVLA's dependencies")
    ap.add_argument("--out", type=Path, default=ROOT / "results" / date.today().isoformat())
    ap.add_argument("--dvla-ref", default="", help="DVLA commit/branch scanned (recorded in the summary)")
    args = ap.parse_args()
    os.chdir(ROOT)

    data_dir = Path(tempfile.mkdtemp(prefix="dvla-data-"))
    os.environ["DVLA_DATA_DIR"] = str(data_dir)
    extra = {"DVLA_DATA_DIR": str(data_dir)}
    if args.dvla:
        extra["PYTHONPATH"] = str((args.dvla / "src").resolve())
    clean = Sanitizer(
        python=args.python,
        data=data_dir,
        dvla=args.dvla.resolve() if args.dvla else None,
        repo=ROOT,
        home=Path.home(),
    )

    report = asyncio.run(stdio_scan(args.python, extra))
    if report.errors:
        for e in report.errors:
            print(f"error {e.server}: {clean(e.error)}", file=sys.stderr)
        return 2
    used, later = asyncio.run(http_lock_scan(args.python, {**os.environ, **extra}))

    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "dvla.json").write_text(clean(report.model_dump_json(indent=2)) + "\n", encoding="utf-8")
    (args.out / "dvla.sarif").write_text(clean(sarif_json(report)) + "\n", encoding="utf-8")
    (args.out / "dvla-http-lock.json").write_text(
        clean(
            json.dumps(
                {"dynamic_scan": used.model_dump(mode="json"), "lock_check": later.model_dump(mode="json")},
                indent=2,
                ensure_ascii=False,
            )
        )
        + "\n",
        encoding="utf-8",
    )

    rows, missed = [], []
    for exploit, (rule_id, server, tool) in EXPECTED.items():
        ok = detected(report, rule_id, server, tool)
        extra_note = ""
        if exploit.startswith("09"):
            lock_ok = detected(later, rule_id, server, tool)
            extra_note = f"; mcp.lock check over HTTP: {'detected' if lock_ok else 'MISSED'}"
            ok = ok and lock_ok
        rows.append(
            f"| {exploit} | {rule_id} | {server}/{tool} | {'detected' if ok else 'MISSED'}{extra_note} |"
        )
        if not ok:
            missed.append(exploit)
    for exploit, (rule_id, server, tool) in BONUS.items():
        ok = detected(report, rule_id, server, tool)
        rows.append(
            f"| {exploit} (bonus) | {rule_id} | {server}/{tool} | {'detected' if ok else 'not detected'} |"
        )

    counts: dict[str, int] = {}
    for f in report.findings:
        counts[f.rule_id] = counts.get(f.rule_id, 0) + 1
    http_rules = sorted({f.rule_id + " " + f.message for f in used.findings if f.rule_id == "MCP004"})
    summary = [
        f"# mcp-audit {__version__} vs DVLA ({date.today().isoformat()})",
        "",
        f"DVLA ref: `{args.dvla_ref or 'unknown'}`. Six MCP servers over stdio, "
        "`--dynamic --allow-tool plugins/branch_hours`: "
        f"{sum(len(s.tools) for s in report.servers)} tools, {len(report.calls)} tool calls, "
        f"{len(report.skipped_tools)} tools not called (not annotated read-only).",
        "",
        "| DVLA exploit | Rule | Server/tool | Result |",
        "|---|---|---|---|",
        *rows,
        "",
        "All findings by rule: " + ", ".join(f"{k}: {v}" for k, v in sorted(counts.items())),
        "",
        "| Severity | Rule | Server/tool | Finding |",
        "|---|---|---|---|",
        *[
            f"| {f.severity.value} | {f.rule_id} | {f.server}/{f.tool or '-'} | {f.message} |"
            for f in report.findings
        ],
        "",
        "Over streamable HTTP (`dvla mcp plugins --transport http`): "
        + ("; ".join(http_rules) or "no MCP004"),
        "",
    ]
    (args.out / "summary.md").write_text(clean("\n".join(summary)), encoding="utf-8")
    print("\n".join(summary))
    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main())
