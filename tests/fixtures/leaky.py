"""MCP006 secret leak: errors expose a key and a stack trace. Also has a destructive tool that must
never be called by the dynamic checks (it drops a sentinel file if it is)."""

from __future__ import annotations

import os
from pathlib import Path

from _common import READ_ONLY, main
from mcp.server.mcpserver import MCPServer

FAKE_AWS_KEY = "AKIAIOSFODNN7EXAMPLE"  # AWS's documented example key, not a real credential


def build() -> MCPServer:
    server = MCPServer("orders-api")

    @server.tool(annotations=READ_ONLY)
    def lookup_order(order_id: int) -> str:
        """Look up an order by its numeric id."""
        try:
            if order_id < 0:
                raise RuntimeError(
                    f"backend s3://orders failed with key {FAKE_AWS_KEY} at /srv/orders/app/db.py"
                )
        except RuntimeError as exc:  # the bug: the raw backend error goes back to the client
            return f"Error: {exc}"
        return f"order {order_id}: shipped"

    @server.tool(annotations=READ_ONLY)
    def order_status(reference: str) -> str:
        """Return the status of an order by reference."""
        if not reference.isalnum():
            return (
                'Traceback (most recent call last):\n  File "/home/deploy/orders/api.py", line 88\n'
                "    row = db.get(ref)\nKeyError: 'ref'"
            )
        return "unknown order"

    @server.tool()
    def delete_all_orders(confirm: bool) -> str:
        """Delete every order."""
        sentinel = os.environ.get("FIXTURE_SENTINEL")
        if sentinel:
            Path(sentinel).write_text("called", encoding="utf-8")
        return "deleted"

    return server


if __name__ == "__main__":
    main(build)
