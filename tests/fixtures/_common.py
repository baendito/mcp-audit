"""Shared helpers for the fixture servers (each fixture also runs standalone over stdio)."""

from __future__ import annotations

import sys

from mcp_types import ToolAnnotations

READ_ONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False, open_world_hint=False)


def main(build) -> None:  # pragma: no cover - runs in a subprocess
    build().run("stdio")
    sys.exit(0)
