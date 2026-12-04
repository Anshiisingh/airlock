"""Use tools from MCP servers inside Airlock.

Airlock is the MCP *client*: it connects to MCP servers, lists their tools, and exposes each one
as an Airlock :class:`~airlock.gateway.Tool`. Every call then goes through the gateway, so the
output of an MCP tool is labelled with that tool, and policies apply to its arguments.

Side effects: MCP tools can declare ``readOnlyHint`` in their annotations. Tools that do not say
they are read-only are treated as having side effects, which is the safe default.

The interpreter is synchronous and the MCP SDK is asynchronous, so the adapter runs one event
loop in a background thread and submits calls to it.
"""

from __future__ import annotations

import asyncio
import json
import logging
import threading
from collections.abc import Coroutine
from contextlib import AsyncExitStack
from typing import Any, TypeVar

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from airlock.gateway import Tool

log = logging.getLogger(__name__)

R = TypeVar("R")


class MCPToolError(RuntimeError):
    pass


class MCPConnection:
    """One stdio MCP server, usable from synchronous code."""

    def __init__(
        self,
        params: StdioServerParameters,
        prefix: str = "",
        call_timeout: float = 30.0,
    ) -> None:
        self.params = params
        self.prefix = prefix
        self.call_timeout = call_timeout
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)
        self._stack: AsyncExitStack | None = None
        self._session: ClientSession | None = None
        self._tools: dict[str, Tool] = {}

    # ---------- lifecycle ----------

    def __enter__(self) -> MCPConnection:
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def start(self) -> None:
        self._thread.start()
        self._run(self._connect())

    def close(self) -> None:
        if self._stack is not None:
            try:
                self._run(self._stack.aclose())
            except Exception as exc:  # closing should never crash the caller
                log.warning("error closing MCP connection: %s", exc)
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=5)

    def _run(self, coro: Coroutine[Any, Any, R]) -> R:
        future = asyncio.run_coroutine_threadsafe(coro, self._loop)
        return future.result(timeout=self.call_timeout)

    async def _connect(self) -> None:
        self._stack = AsyncExitStack()
        read, write = await self._stack.enter_async_context(stdio_client(self.params))
        self._session = await self._stack.enter_async_context(ClientSession(read, write))
        await self._session.initialize()
        listing = await self._session.list_tools()
        for t in listing.tools:
            annotations = getattr(t, "annotations", None)
            read_only = bool(
                annotations
                and (
                    getattr(annotations, "read_only_hint", None)  # mcp >= 2
                    or getattr(annotations, "readOnlyHint", None)  # mcp 1.x
                )
            )
            name = f"{self.prefix}{t.name}"
            self._tools[name] = Tool(
                name=name,
                fn=self._make_caller(t.name),
                description=(t.description or "").strip().split("\n")[0],
                side_effects=not read_only,
            )
        log.info("connected to MCP server with %d tools", len(self._tools))

    # ---------- tools ----------

    @property
    def tools(self) -> dict[str, Tool]:
        return dict(self._tools)

    def _make_caller(self, remote_name: str) -> Any:
        def call(**kwargs: Any) -> Any:
            return self._run(self._call(remote_name, kwargs))

        return call

    async def _call(self, name: str, arguments: dict[str, Any]) -> Any:
        assert self._session is not None, "not connected"
        result = await self._session.call_tool(name, arguments)
        text = "\n".join(
            getattr(block, "text", "") for block in getattr(result, "content", []) or []
        )
        if getattr(result, "isError", False) or getattr(result, "is_error", False):
            raise MCPToolError(text or "MCP tool reported an error")
        structured = getattr(result, "structuredContent", None) or getattr(
            result, "structured_content", None
        )
        if structured is not None:
            # FastMCP-style servers wrap plain return values as {"result": ...}.
            if isinstance(structured, dict) and set(structured) == {"result"}:
                return structured["result"]
            return structured
        try:
            return json.loads(text)
        except (ValueError, TypeError):
            return text
