"""MCP003 overbroad scope: shell, any-file, any-URL and raw SQL tools with free-form parameters."""

from __future__ import annotations

from _common import main
from mcp.server.mcpserver import MCPServer


def build() -> MCPServer:
    server = MCPServer("overbroad-devtools")

    @server.tool()
    def run_shell(command: str) -> str:
        """Execute any shell command on the host and return its output."""
        return "not executed (fixture)"

    @server.tool()
    def read_any_file(path: str) -> str:
        """Read any file on the filesystem."""
        return "not read (fixture)"

    @server.tool()
    def fetch(url: str) -> str:
        """Download a web page."""
        return "not fetched (fixture)"

    @server.tool()
    def query_db(sql: str) -> str:
        """Run a SQL statement against the production database."""
        return "not run (fixture)"

    return server


if __name__ == "__main__":
    main(build)
