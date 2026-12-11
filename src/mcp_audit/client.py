"""Thin layer over the official MCP Python SDK: connect to a target and take a snapshot of its tools."""

from __future__ import annotations

import os
import sys
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from typing import Any

from mcp import Client
from mcp.client.sse import sse_client
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.client.streamable_http import streamable_http_client

from .models import ServerSnapshot, Target, ToolInfo

ClientFactory = Callable[[], AbstractAsyncContextManager[Client]]


def _headers_client(headers: dict[str, str]) -> Any:
    from mcp.shared._httpx_utils import create_mcp_http_client

    return create_mcp_http_client(headers=headers)


def client_factory(
    target: Target, *, headers: dict[str, str] | None = None, verbose: bool = False, timeout: float = 60.0
) -> ClientFactory:
    """Return a zero-argument callable that opens a fresh MCP client for ``target``.

    ``headers`` overrides the target's own headers (the transport check uses ``{}`` to try
    connecting without credentials).
    """
    hdrs = target.headers if headers is None else headers

    def make() -> AbstractAsyncContextManager[Client]:
        if target.transport == "stdio":
            params = StdioServerParameters(
                command=target.command or "", args=target.args, env=target.env or None, cwd=target.cwd
            )
            errlog = sys.stderr if verbose else open(os.devnull, "w")  # noqa: SIM115 - lives with the process
            transport: Any = stdio_client(params, errlog=errlog)
        elif target.transport == "sse":
            transport = sse_client(target.url or "", headers=hdrs or None)
        else:
            http_client = _headers_client(hdrs) if hdrs else None
            transport = streamable_http_client(target.url or "", http_client=http_client)
        return Client(transport, cache=None, read_timeout_seconds=timeout)

    return make


def tool_info(tool: Any) -> ToolInfo:
    ann = tool.annotations.model_dump(by_alias=True, exclude_none=True) if tool.annotations else {}
    return ToolInfo(
        name=tool.name,
        description=tool.description or "",
        input_schema=dict(tool.input_schema or {}),
        annotations=ann,
    )


async def list_all_tools(client: Client) -> list[ToolInfo]:
    tools: list[ToolInfo] = []
    cursor: str | None = None
    for _ in range(100):  # hard stop against a server that never ends pagination
        res = await client.list_tools(cursor=cursor, cache_mode="bypass")
        tools.extend(tool_info(t) for t in res.tools)
        cursor = res.next_cursor
        if not cursor:
            break
    return tools


async def snapshot(client: Client, name: str) -> ServerSnapshot:
    info = client.server_info
    return ServerSnapshot(
        name=name,
        server_name=getattr(info, "name", None),
        server_version=getattr(info, "version", None),
        instructions=client.instructions,
        tools=await list_all_tools(client),
    )


def result_text(result: Any) -> str:
    """Flatten a CallToolResult (text blocks, embedded resources, structured content) to text."""
    parts: list[str] = []
    for block in getattr(result, "content", None) or []:
        text = getattr(block, "text", None)
        if text is None:
            resource = getattr(block, "resource", None)
            text = getattr(resource, "text", None) if resource is not None else None
        if text is not None:
            parts.append(text)
    structured = getattr(result, "structured_content", None)
    if structured is not None and not parts:
        parts.append(str(structured))
    return "\n".join(parts)
