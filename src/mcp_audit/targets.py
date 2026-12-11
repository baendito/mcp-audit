"""Build scan targets from an MCP client config file, a command line or a URL."""

from __future__ import annotations

import json
import os
import re
import shlex
from pathlib import Path
from urllib.parse import urlsplit

from .models import Target


class ConfigError(ValueError):
    pass


def _expand(value: str) -> str:
    """Expand ${VAR} / $VAR / %VAR% so tokens can stay in the environment instead of the file."""
    value = re.sub(r"\$\{env:([A-Za-z_]\w*)\}", r"${\1}", value)  # VS Code style
    return os.path.expandvars(value)


def _line_of(text: str, name: str) -> int | None:
    m = re.search(rf'"{re.escape(name)}"\s*:', text)
    return text.count("\n", 0, m.start()) + 1 if m else None


def from_config(path: str | Path) -> list[Target]:
    """Claude Desktop / Cursor (`mcpServers`) and VS Code (`servers`) formats."""
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8")
        data = json.loads(text)
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"cannot read config {p}: {exc}") from exc
    servers = data.get("mcpServers") or data.get("servers") or (data.get("mcp") or {}).get("servers")
    if not isinstance(servers, dict) or not servers:
        raise ConfigError(f"{p}: no 'mcpServers' / 'servers' object found")
    targets = []
    for name, spec in servers.items():
        if not isinstance(spec, dict):
            raise ConfigError(f"{p}: server '{name}' is not an object")
        if spec.get("disabled"):
            continue
        targets.append(_from_spec(name, spec, source=p.as_posix(), line=_line_of(text, name)))
    return targets


def _from_spec(name: str, spec: dict, source: str | None = None, line: int | None = None) -> Target:
    if spec.get("command"):
        return Target(
            name=name,
            transport="stdio",
            command=_expand(str(spec["command"])),
            args=[_expand(str(a)) for a in spec.get("args") or []],
            env={k: _expand(str(v)) for k, v in (spec.get("env") or {}).items()},
            cwd=spec.get("cwd"),
            source=source,
            source_line=line,
        )
    url = spec.get("url") or spec.get("serverUrl")
    if url:
        kind = str(spec.get("type") or spec.get("transport") or "").lower()
        transport = "sse" if kind == "sse" or urlsplit(url).path.rstrip("/").endswith("/sse") else "http"
        return Target(
            name=name,
            transport=transport,
            url=_expand(str(url)),
            headers={k: _expand(str(v)) for k, v in (spec.get("headers") or {}).items()},
            source=source,
            source_line=line,
        )
    raise ConfigError(f"server '{name}' has neither 'command' nor 'url'")


def from_command(command: str, name: str | None = None) -> Target:
    parts = shlex.split(command, posix=os.name != "nt")
    parts = [p[1:-1] if len(p) > 1 and p[0] == p[-1] and p[0] in "\"'" else p for p in parts]
    if not parts:
        raise ConfigError("empty --server command")
    return Target(
        name=name or Path(parts[-1] if len(parts) > 1 else parts[0]).stem,
        transport="stdio",
        command=parts[0],
        args=parts[1:],
    )


def from_url(
    url: str, name: str | None = None, headers: dict[str, str] | None = None, transport: str | None = None
) -> Target:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ConfigError(f"not an http(s) URL: {url}")
    kind = transport or ("sse" if parts.path.rstrip("/").endswith("/sse") else "http")
    default = parts.hostname + (f":{parts.port}" if parts.port else "")
    return Target(name=name or default, transport=kind, url=url, headers=headers or {})
