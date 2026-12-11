from __future__ import annotations

import importlib
import sys
from pathlib import Path

import pytest
from mcp import Client

from mcp_audit.scanner import ScanItem

FIXTURES = Path(__file__).parent / "fixtures"
sys.path.insert(0, str(FIXTURES))


def inproc(module: str, name: str | None = None) -> ScanItem:
    """A ScanItem that talks real MCP to a fixture server built in this process (fast)."""
    mod = importlib.import_module(module)
    server = mod.build()
    return ScanItem(name or module, lambda: Client(server, cache=None))


def fixture_cmd(module: str) -> str:
    return f'"{sys.executable}" "{FIXTURES / (module + ".py")}"'


@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES
