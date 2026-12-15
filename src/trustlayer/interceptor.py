"""Interception hooks between an MCP client and an MCP server.

A transport adapter (stdio today, HTTP later) owns the byte streams and calls
an Interceptor for every decoded message. The interceptor decides what goes
where by calling ``ctx.to_server`` / ``ctx.to_client``: forward unchanged,
forward a rewritten copy, answer the client itself, or drop the message.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Coroutine, Protocol

from . import jsonrpc
from .jsonrpc import Message

Send = Callable[[Message], Awaitable[None]]


@dataclass
class PendingRequest:
    method: str
    params: dict[str, Any]
    started: float = field(default_factory=time.perf_counter)


@dataclass
class ProxyContext:
    """What an interceptor can do and see. One per proxied connection."""

    server_id: str
    transport: str
    to_server: Send
    to_client: Send
    # Run a coroutine in the background, e.g. a call held for human approval.
    spawn: Callable[[Coroutine[Any, Any, Any]], "asyncio.Task[Any]"]
    # Requests the client sent that the server has not answered yet, by id.
    pending_from_client: dict[Any, PendingRequest] = field(default_factory=dict)
    # Requests the server sent to the client (pre-2026 sampling, elicitation, roots).
    pending_from_server: dict[Any, PendingRequest] = field(default_factory=dict)
    protocol_version: str | None = None
    client_info: dict[str, Any] | None = None


class Interceptor(Protocol):
    async def on_client_message(self, msg: Message, ctx: ProxyContext) -> None: ...

    async def on_server_message(
        self, msg: Message, ctx: ProxyContext, request: PendingRequest | None
    ) -> None: ...


class Passthrough:
    """Forwards everything unchanged. The baseline the policy interceptor builds on."""

    async def on_client_message(self, msg: Message, ctx: ProxyContext) -> None:
        await ctx.to_server(msg)

    async def on_server_message(
        self, msg: Message, ctx: ProxyContext, request: PendingRequest | None
    ) -> None:
        await ctx.to_client(msg)


def note_client_message(msg: Message, ctx: ProxyContext) -> None:
    """Codec bookkeeping for a message travelling client -> server."""
    k = jsonrpc.kind(msg)
    if k == "request":
        params = msg.get("params") or {}
        ctx.pending_from_client[msg["id"]] = PendingRequest(msg["method"], params)
        if msg["method"] == "initialize":  # pre-2026 handshake
            ctx.protocol_version = params.get("protocolVersion")
            ctx.client_info = params.get("clientInfo")
        meta = params.get("_meta") or {}
        # 2026-07-28: every request carries its version and client info in _meta.
        for key, value in meta.items():
            if key.endswith("/protocolVersion") and isinstance(value, str):
                ctx.protocol_version = value
            elif key.endswith("/clientInfo") and isinstance(value, dict):
                ctx.client_info = value


def take_pending(msg: Message, ctx: ProxyContext) -> PendingRequest | None:
    """Pair a server response with the client request it answers."""
    if jsonrpc.kind(msg) in ("response", "error"):
        return ctx.pending_from_client.pop(msg.get("id"), None)
    return None
