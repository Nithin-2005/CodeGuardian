"""Thin synchronous MCP client used by every agent.

* If `<NAME>_MCP_URL` is configured the call goes over the MCP Streamable HTTP transport
  to the containerised MCP server (production / docker-compose).
* Otherwise the server object is imported and the call still goes through the real MCP
  protocol, over the SDK's in-memory transport (local development and tests).

Either way agents only ever see MCP tools, never the implementation."""
from __future__ import annotations

import asyncio
import concurrent.futures
import contextvars
import importlib
import json
import time
from contextlib import asynccontextmanager
from typing import Any

from mcp import Client

from . import telemetry, tracing
from .config import get_settings
from .logging import correlation_id, get_logger

log = get_logger("mcp")

_SERVERS = {
    "repo": ("repo_mcp_url", "mcp_servers.repo_mcp.server"),
    "analysis": ("analysis_mcp_url", "mcp_servers.analysis_mcp.server"),
    "github": ("github_mcp_url", "mcp_servers.github_mcp.server"),
}


class MCPToolError(RuntimeError):
    pass


def _target(server: str) -> Any:
    attr, module = _SERVERS[server]
    url = getattr(get_settings(), attr)
    if url:
        return url.rstrip("/") + ("" if url.rstrip("/").endswith("/mcp") else "/mcp")
    return importlib.import_module(module).mcp


def _parse(result: Any) -> Any:
    if getattr(result, "is_error", False):
        text = " ".join(getattr(c, "text", "") for c in result.content)
        raise MCPToolError(text or "MCP tool error")
    structured = getattr(result, "structured_content", None)
    if isinstance(structured, dict) and "result" in structured and len(structured) == 1:
        value = structured["result"]
    elif structured:
        value = structured
    else:
        text = "".join(getattr(c, "text", "") for c in result.content)
        try:
            value = json.loads(text)
        except (json.JSONDecodeError, TypeError):
            value = text
    if isinstance(value, dict) and value.get("error") and len(value) <= 2:
        raise MCPToolError(str(value["error"]))
    return value


@asynccontextmanager
async def _client(server: str, **kwargs: Any):
    """An MCP client session. Over HTTP the request carries the W3C traceparent header, so the MCP
    server's request span and access log join the caller's trace (the SDK's own HTTP client,
    httpx2, is not covered by the OpenTelemetry httpx instrumentation)."""
    target = _target(server)
    if not isinstance(target, str):
        async with Client(target, **kwargs) as client:
            yield client
        return
    from mcp.client.streamable_http import streamable_http_client
    from mcp.shared._httpx_utils import create_mcp_http_client

    async with create_mcp_http_client(headers=tracing.propagation_headers()) as http:
        async with Client(streamable_http_client(target, http_client=http), **kwargs) as client:
            yield client


async def acall(server: str, tool: str, args: dict[str, Any] | None = None, timeout: float = 300) -> Any:
    async with _client(server, read_timeout_seconds=timeout) as client:
        res = await client.call_tool(tool, args or {})
    return _parse(res)


async def alist_tools(server: str) -> list[Any]:
    async with _client(server) as client:
        res = await client.list_tools()
    return list(res.tools)


def _run(coro_factory) -> Any:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro_factory())
    # Called from inside an event loop (e.g. FastAPI handler): run on a worker thread.
    # copy_context keeps the correlation id and the active trace span on the worker thread.
    ctx = contextvars.copy_context()
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(ctx.run, lambda: asyncio.run(coro_factory())).result()


def call(server: str, tool: str, args: dict[str, Any] | None = None, timeout: float = 300,
         caller: str = "agent") -> Any:
    """Call an MCP tool synchronously and return its parsed JSON result."""
    sid = correlation_id.get()
    telemetry.record(sid, tool_calls=1)
    start = time.perf_counter()
    status = "ok"
    try:
        with tracing.span(f"MCP {server}.{tool}", kind=tracing.trace.SpanKind.CLIENT, scan_id=sid,
                          **{"rpc.system": "mcp", "rpc.service": f"{server}-mcp", "rpc.method": tool,
                             "codeguardian.source": caller}):
            return _run(lambda: acall(server, tool, args, timeout))
    except Exception:
        status = "error"
        raise
    finally:
        # Tool calls are recorded as MCP hops (aggregated in the UI trace view).
        telemetry.add_trace(sid, {
            "protocol": "MCP", "source": caller, "target": f"{server}-mcp", "operation": tool,
            "status": status, "duration_ms": round((time.perf_counter() - start) * 1000, 1),
            "started_at": time.time(),
        })


def list_tools(server: str) -> list[dict[str, Any]]:
    tools = _run(lambda: alist_tools(server))
    return [{"name": t.name, "description": (t.description or "").strip().splitlines()[0] if t.description else ""}
            for t in tools]
