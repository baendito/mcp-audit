"""MCP004 fixture: the clean server over streamable HTTP, in two flavours.

``open``   no auth, no Origin validation, CORS ``*``          -> MCP004 findings
``secure`` bearer token, Origin validation, no CORS headers    -> no MCP004 findings

``sse``    legacy HTTP+SSE transport (endpoint /sse), no Origin validation

Usage: python http_server.py open|secure|sse PORT
"""

from __future__ import annotations

import sys

import uvicorn
from clean import build
from starlette.middleware.cors import CORSMiddleware
from starlette.responses import JSONResponse

TOKEN = "fixture-token"


class BearerAuth:
    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            headers = dict(scope.get("headers") or [])
            if headers.get(b"authorization", b"").decode() != f"Bearer {TOKEN}":
                await JSONResponse({"error": "unauthorized"}, status_code=401)(scope, receive, send)
                return
        await self.app(scope, receive, send)


def make_app(mode: str):
    server = build()
    if mode == "sse":  # legacy HTTP+SSE transport, no Origin validation
        from mcp.server.transport_security import TransportSecuritySettings

        return server.sse_app(
            transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False)
        )
    if mode == "open":
        from mcp.server.transport_security import TransportSecuritySettings

        app = server.streamable_http_app(
            transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False)
        )
        return CORSMiddleware(app, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
    return BearerAuth(server.streamable_http_app(host="127.0.0.1"))


if __name__ == "__main__":  # pragma: no cover - runs in a subprocess
    mode, port = sys.argv[1], int(sys.argv[2])
    uvicorn.run(make_app(mode), host="127.0.0.1", port=port, log_level="warning")
