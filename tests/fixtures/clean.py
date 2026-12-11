"""A well-behaved server: narrow tools, constrained schemas, read-only annotations. Expect 0 findings."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Literal

from _common import READ_ONLY, main
from mcp.server.mcpserver import MCPServer
from pydantic import Field

FORECAST = {"Madrid": "sunny, 21 °C", "Sevilla": "sunny, 27 °C", "Bilbao": "rain, 14 °C"}


def build() -> MCPServer:
    server = MCPServer("clean-weather", instructions="Weather and time utilities for Spanish cities.")

    @server.tool(annotations=READ_ONLY)
    def get_weather(city: Literal["Madrid", "Sevilla", "Bilbao"]) -> str:
        """Return today's forecast for a supported Spanish city."""
        return f"{city}: {FORECAST[city]}"

    @server.tool(annotations=READ_ONLY)
    def add(a: int, b: int) -> int:
        """Add two integers."""
        return a + b

    @server.tool(annotations=READ_ONLY)
    def get_time(timezone_offset: Annotated[str, Field(pattern=r"^[+-]\d{2}:\d{2}$")] = "+01:00") -> str:
        """Devuelve la hora actual en el desfase horario indicado (por ejemplo +01:00)."""
        return datetime.now(UTC).isoformat(timespec="seconds") + f" (offset {timezone_offset})"

    return server


if __name__ == "__main__":
    main(build)
