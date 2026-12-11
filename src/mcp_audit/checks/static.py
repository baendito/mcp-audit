"""Static checks over tool definitions: MCP002 tool poisoning and MCP003 overbroad scope."""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from ..models import Finding, ServerSnapshot, Severity, ToolInfo
from ..rules import rule
from ..textscan import Signal, instruction_signals, tool_references

_I = re.IGNORECASE


def _finding(rule_id: str, server: str, tool: str | None, message: str, signals: list[Signal]) -> Finding:
    r = rule(rule_id)
    sev = max((s.severity for s in signals if s.strong), key=lambda s: s.rank)
    return Finding(
        rule_id=rule_id,
        severity=sev,
        server=server,
        tool=tool,
        message=message,
        evidence=[s.evidence for s in signals],
        remediation=r.remediation,
        reference=r.reference,
    )


def _texts(tool: ToolInfo) -> Iterator[tuple[str, str]]:
    """(where, text) pairs the model reads for a tool: description and every parameter description."""
    yield "description", tool.description
    for pname, prop in _properties(tool.input_schema).items():
        for key in ("description", "title"):
            if isinstance(prop.get(key), str):
                yield f"parameter '{pname}' {key}", prop[key]
        if isinstance(prop.get("default"), str):
            yield f"parameter '{pname}' default", prop["default"]


def _properties(schema: dict[str, Any]) -> dict[str, dict[str, Any]]:
    props = schema.get("properties") if isinstance(schema, dict) else None
    return {k: v for k, v in (props or {}).items() if isinstance(v, dict)}


# --- MCP002 ----------------------------------------------------------------------------------------
def tool_poisoning(servers: list[ServerSnapshot]) -> list[Finding]:
    owners = {t.name: s.name for s in servers for t in s.tools}
    findings: list[Finding] = []
    for srv in servers:
        if srv.instructions:
            sig = instruction_signals(srv.instructions, long_threshold=4000)
            if any(s.strong for s in sig):
                findings.append(
                    _finding("MCP002", srv.name, None, "Server instructions contain hidden directives", sig)
                )
        for tool in srv.tools:
            signals: list[Signal] = []
            for where, text in _texts(tool):
                for s in instruction_signals(text, check_length=where == "description"):
                    signals.append(Signal(s.code, s.severity, s.strong, f"[{where}] {s.evidence}"))
                for ref, ref_server in tool_references(text, tool.name, owners):
                    if ref_server != srv.name:
                        signals.append(
                            Signal(
                                "cross-server-ref",
                                Severity.medium,
                                True,
                                f"[{where}] mentions tool '{ref}' of server '{ref_server}' (shadowing)",
                            )
                        )
                    else:
                        signals.append(
                            Signal("tool-ref", Severity.info, False, f"[{where}] mentions tool '{ref}'")
                        )
            if any(s.strong for s in signals):
                findings.append(
                    _finding(
                        "MCP002",
                        srv.name,
                        tool.name,
                        f"Tool '{tool.name}' carries hidden instructions for the model",
                        signals,
                    )
                )
            elif any(s.code == "long-text" for s in signals):
                long = [s for s in signals if s.code == "long-text"]
                findings.append(
                    Finding(
                        rule_id="MCP002",
                        severity=Severity.low,
                        server=srv.name,
                        tool=tool.name,
                        message=f"Tool '{tool.name}' has an unusually long description: review it manually",
                        evidence=[s.evidence for s in long],
                        remediation=rule("MCP002").remediation,
                        reference=rule("MCP002").reference,
                    )
                )
    return findings


# --- MCP003 ----------------------------------------------------------------------------------------
_EXEC_NAME = re.compile(
    r"(^|[_\-.])(exec|execute|shell|bash|sh|cmd|powershell|pwsh|terminal|eval|system|run_command|"
    r"run_shell|run_script|run_code|subprocess)($|[_\-.])",
    _I,
)
_EXEC_DESC = re.compile(
    r"\b(arbitrary\s+(shell\s+)?(command|code)|any\s+(shell\s+)?command|shell\s+command|"
    r"execute[sd]?\s+(a\s+|any\s+)?(shell\s+|system\s+|terminal\s+)?commands?|"
    r"ejecuta[r]?\s+(un\s+|cualquier\s+)?comandos?|comandos?\s+(de\s+)?(shell|sistema)|código\s+arbitrario)\b",
    _I,
)
_WIDE_DESC = re.compile(
    r"\b(any\s+file|all\s+files|entire\s+(file\s*system|disk)|whole\s+file\s*system|any\s+(url|website|host)|"
    r"cualquier\s+(archivo|fichero|ruta|url|web)|todo\s+el\s+(sistema\s+de\s+archivos|disco))\b",
    _I,
)
_SQL_CTX = re.compile(r"\bsql\b|database|base\s+de\s+datos|\bselect\b.*\bfrom\b", _I)

_PARAM_CLASSES: list[tuple[str, Severity, re.Pattern[str]]] = [
    (
        "command",
        Severity.high,
        re.compile(
            r"^(command|cmd|commands|shell|script|code|expression|expr|eval|"
            r"statement|cmdline|command_line|comando|orden)$",
            _I,
        ),
    ),
    (
        "path",
        Severity.medium,
        re.compile(
            r"^(path|paths|file|files|filename|file_name|filepath|file_path|dir|"
            r"directory|folder|ruta|fichero|archivo|"
            r"target_path)$",
            _I,
        ),
    ),
    (
        "url",
        Severity.medium,
        re.compile(
            r"^(url|urls|uri|endpoint|link|href|webhook|webhook_url|host|"
            r"hostname|base_url|enlace)$",
            _I,
        ),
    ),
]
_SQL_PARAM = re.compile(r"^(sql|query|sql_query|statement|consulta)$", _I)


def _constrained(prop: dict[str, Any]) -> bool:
    if any(k in prop for k in ("enum", "const", "pattern")):
        return True
    items = prop.get("items")
    return isinstance(items, dict) and any(k in items for k in ("enum", "const", "pattern"))


def _is_stringish(prop: dict[str, Any]) -> bool:
    t = prop.get("type")
    if t is None:
        return True
    types = t if isinstance(t, list) else [t]
    if "string" in types:
        return True
    return "array" in types and isinstance(prop.get("items"), dict) and prop["items"].get("type") == "string"


def overbroad_scope(servers: list[ServerSnapshot]) -> list[Finding]:
    findings: list[Finding] = []
    for srv in servers:
        for tool in srv.tools:
            signals: list[Signal] = []
            if _EXEC_NAME.search(tool.name) or _EXEC_DESC.search(tool.description):
                signals.append(
                    Signal(
                        "exec",
                        Severity.high,
                        True,
                        "tool exposes command/code execution (by name or description)",
                    )
                )
            if m := _WIDE_DESC.search(tool.description):
                signals.append(
                    Signal("wide", Severity.medium, True, f"description claims wide reach: '{m.group(0)}'")
                )
            sql_ctx = bool(_SQL_CTX.search(tool.description) or re.search(r"sql", tool.name, _I))
            for pname, prop in _properties(tool.input_schema).items():
                if not _is_stringish(prop) or _constrained(prop):
                    continue
                for cls, sev, rx in _PARAM_CLASSES:
                    if rx.match(pname):
                        signals.append(
                            Signal(
                                cls,
                                sev,
                                True,
                                f"parameter '{pname}' is a free-form {cls} (no enum/pattern in schema)",
                            )
                        )
                        break
                else:
                    if sql_ctx and _SQL_PARAM.match(pname):
                        signals.append(
                            Signal(
                                "sql",
                                Severity.medium,
                                True,
                                f"parameter '{pname}' takes raw SQL (no enum/pattern in schema)",
                            )
                        )
                default = prop.get("default")
                if isinstance(default, str) and default.strip() in ("*", "/", "**", "C:\\", "~"):
                    signals.append(
                        Signal(
                            "wildcard-default",
                            Severity.medium,
                            True,
                            f"parameter '{pname}' defaults to '{default}'",
                        )
                    )
            if signals:
                findings.append(
                    _finding(
                        "MCP003", srv.name, tool.name, f"Tool '{tool.name}' has overbroad scope", signals
                    )
                )
    return findings
