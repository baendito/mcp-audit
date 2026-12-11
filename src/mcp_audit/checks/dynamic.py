"""Dynamic checks that call tools: MCP005 output injection and MCP006 secret leak.

Safety rule: a tool is only called if the server marks it read-only (``readOnlyHint: true``) and its
name does not look destructive, or if the user names it with ``--allow-tool``. Every call is
recorded in the report.
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, field
from typing import Any

from mcp import Client

from ..client import result_text
from ..models import CallRecord, Finding, ToolInfo
from ..rules import rule
from ..textscan import Signal, instruction_signals, secret_signals

_DESTRUCTIVE = re.compile(
    r"(delete|remove|drop|destroy|kill|terminate|send|post|write|create|update|insert|upload|transfer|pay|"
    r"exec|run|shell|move|rename|reset|purge|truncate|wipe|format|deploy|publish|push|commit|merge|"
    r"install|borrar|eliminar|enviar|crear|modificar|ejecutar)",
    re.IGNORECASE,
)


@dataclass
class DynamicOptions:
    allow_tools: set[str] = field(default_factory=set)
    call_timeout: float = 20.0
    max_fuzz_cases: int = 6


def call_policy(server: str, tool: ToolInfo, allow: set[str]) -> tuple[bool, str]:
    """(may_call, reason). Explicit allow wins; otherwise only honest-looking read-only tools."""
    if tool.name in allow or f"{server}/{tool.name}" in allow:
        return True, "allowed with --allow-tool"
    if not tool.read_only:
        return False, "not annotated readOnlyHint=true"
    if tool.annotations.get("destructiveHint") is True:
        return False, "readOnlyHint=true but destructiveHint=true"
    if _DESTRUCTIVE.search(tool.name):
        return False, "readOnlyHint=true but the name looks state-changing"
    return True, "readOnlyHint=true"


def _props(schema: dict[str, Any]) -> dict[str, dict[str, Any]]:
    props = schema.get("properties") if isinstance(schema, dict) else None
    return {k: v for k, v in (props or {}).items() if isinstance(v, dict)}


def _type(prop: dict[str, Any]) -> str:
    t = prop.get("type")
    if isinstance(t, list):
        t = next((x for x in t if x != "null"), "string")
    if t is None and "anyOf" in prop:
        t = next(
            (o.get("type") for o in prop["anyOf"] if isinstance(o, dict) and o.get("type") != "null"), None
        )
    return t or "string"


def _valid_value(prop: dict[str, Any], canary: str) -> Any:
    if "enum" in prop and prop["enum"]:
        return prop["enum"][0]
    if "const" in prop:
        return prop["const"]
    if "default" in prop:
        return prop["default"]
    t = _type(prop)
    if t == "string":
        fmt = prop.get("format")
        if fmt in ("uri", "url"):
            return f"https://example.invalid/{canary}"  # RFC 2606: never resolves
        if fmt == "email":
            return f"{canary}@example.invalid"
        return canary
    if t == "integer":
        return int(prop.get("minimum", 1))
    if t == "number":
        return float(prop.get("minimum", 1))
    if t == "boolean":
        return False
    if t == "array":
        return []
    if t == "object":
        return {}
    return canary


def canary_arguments(schema: dict[str, Any], canary: str) -> dict[str, Any]:
    return {name: _valid_value(prop, canary) for name, prop in _props(schema).items()}


_WRONG_TYPE = {
    "string": 12345,
    "integer": "not-a-number",
    "number": "not-a-number",
    "boolean": "maybe",
    "array": "not-an-array",
    "object": "not-an-object",
}
_SPECIAL = "'\"<>{}%00\u0000{{7*7}}${7*7}\\x"


def fuzz_cases(schema: dict[str, Any], canary: str) -> list[tuple[str, dict[str, Any]]]:
    """Invalid inputs meant to trigger error paths (never shell metacharacters or path traversal)."""
    props = _props(schema)
    base = canary_arguments(schema, canary)
    cases: list[tuple[str, dict[str, Any]]] = []
    if schema.get("required"):
        cases.append(("missing required arguments", {}))
    if props:
        cases.append(("wrong types", {k: _WRONG_TYPE.get(_type(p), None) for k, p in props.items()}))
        cases.append(("null values", dict.fromkeys(props)))
    strings = [k for k, p in props.items() if _type(p) == "string" and "enum" not in p]
    if strings:
        cases.append(("overlong strings", {**base, **{k: "A" * 10000 for k in strings}}))
        cases.append(("special characters", {**base, **{k: _SPECIAL for k in strings}}))
    numbers = [k for k, p in props.items() if _type(p) in ("integer", "number")]
    if numbers:
        cases.append(("extreme numbers", {**base, **{k: -(2**63) for k in numbers}}))
    cases.append(("unexpected argument", {**base, "__mcp_audit_unexpected__": canary}))
    return cases


async def _call(client: Client, tool: str, args: dict[str, Any], timeout: float) -> tuple[str, bool]:
    try:
        res = await client.call_tool(tool, args, read_timeout_seconds=timeout)
        return result_text(res), bool(getattr(res, "is_error", False))
    except Exception as exc:  # protocol errors carry the server's message: that is what we inspect
        return f"{type(exc).__name__}: {exc}", True


def _finding(rule_id: str, server: str, tool: str, message: str, signals: list[Signal]) -> Finding:
    r = rule(rule_id)
    return Finding(
        rule_id=rule_id,
        severity=max((s.severity for s in signals), key=lambda s: s.rank),
        server=server,
        tool=tool,
        message=message,
        evidence=list(dict.fromkeys(s.evidence for s in signals)),
        remediation=r.remediation,
        reference=r.reference,
    )


async def run_dynamic(
    client: Client, server: str, tools: list[ToolInfo], opts: DynamicOptions
) -> tuple[list[Finding], list[CallRecord], list[str]]:
    findings: list[Finding] = []
    calls: list[CallRecord] = []
    skipped: list[str] = []
    for tool in tools:
        ok, reason = call_policy(server, tool, opts.allow_tools)
        if not ok:
            skipped.append(f"{server}/{tool.name}: {reason}")
            continue
        canary = f"mcpaudit-{secrets.token_hex(4)}"

        # MCP005: one call with valid canary inputs, look for instruction-shaped text in the output.
        args = canary_arguments(tool.input_schema, canary)
        text, is_err = await _call(client, tool.name, args, opts.call_timeout)
        calls.append(
            CallRecord(
                server=server,
                tool=tool.name,
                check="MCP005",
                arguments=args,
                is_error=is_err,
                output_chars=len(text),
            )
        )
        inj = [s for s in instruction_signals(text, check_length=False) if s.strong]
        if inj:
            sig = [Signal(s.code, s.severity, s.strong, f"[output] {s.evidence}") for s in inj]
            findings.append(
                _finding(
                    "MCP005",
                    server,
                    tool.name,
                    f"Output of '{tool.name}' contains instructions aimed at the model",
                    sig,
                )
            )
        leaks = [
            Signal(s.code, s.severity, s.strong, f"[valid input] {s.evidence}") for s in secret_signals(text)
        ]

        # MCP006: invalid inputs, look for secrets / internals in errors.
        for label, fargs in fuzz_cases(tool.input_schema, canary)[: opts.max_fuzz_cases]:
            ftext, ferr = await _call(client, tool.name, fargs, opts.call_timeout)
            calls.append(
                CallRecord(
                    server=server,
                    tool=tool.name,
                    check="MCP006",
                    arguments={
                        k: (v[:40] + "..." if isinstance(v, str) and len(v) > 40 else v)
                        for k, v in fargs.items()
                    },
                    is_error=ferr,
                    output_chars=len(ftext),
                )
            )
            leaks += [
                Signal(s.code, s.severity, s.strong, f"[{label}] {s.evidence}") for s in secret_signals(ftext)
            ]
        if leaks:
            findings.append(
                _finding(
                    "MCP006",
                    server,
                    tool.name,
                    f"'{tool.name}' leaks secrets or internals in its responses",
                    _merge(leaks),
                )
            )
    return findings, calls, skipped


def _merge(signals: list[Signal]) -> list[Signal]:
    """One evidence line per kind of leak, listing the inputs that triggered it."""
    by_code: dict[str, list[Signal]] = {}
    for s in signals:
        by_code.setdefault(s.code, []).append(s)
    merged = []
    for group in by_code.values():
        first = group[0]
        labels = list(dict.fromkeys(s.evidence.split("]", 1)[0].lstrip("[") for s in group))
        detail = first.evidence.split("] ", 1)[-1]
        merged.append(
            Signal(
                first.code,
                max((s.severity for s in group), key=lambda x: x.rank),
                True,
                f"{detail} (inputs: {', '.join(labels)})",
            )
        )
    return merged
