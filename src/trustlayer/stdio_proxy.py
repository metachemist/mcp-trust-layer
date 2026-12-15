"""stdio transport adapter: wrap a real MCP server launched as a child process.

The MCP client launches ``trustlayer run ... -- <server command>`` instead of
the server. We read newline-delimited JSON-RPC from our stdin (client side)
and from the child's stdout (server side), pass every message through the
interceptor, and write what it emits to the other side. The child's stderr is
inherited, so server logs pass straight through.

Nothing but JSON-RPC may ever be written to our stdout; proxy diagnostics go
to stderr via ``logging``.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import signal
import sys
from typing import Any

from . import jsonrpc
from .audit import AuditStore
from .interceptor import (
    Interceptor,
    PendingRequest,
    ProxyContext,
    note_client_message,
    take_pending,
)

log = logging.getLogger("trustlayer.stdio")

# Large tool results (file contents, images) must not hit asyncio's 64 KiB line limit.
LINE_LIMIT = 64 * 1024 * 1024


class StdioProxy:
    def __init__(
        self,
        command: list[str],
        interceptor: Interceptor,
        server_id: str,
        audit: AuditStore | None = None,
    ) -> None:
        self.command = command
        self.interceptor = interceptor
        self.audit = audit
        self._stdout_lock = asyncio.Lock()
        self._child_lock = asyncio.Lock()
        self._child: asyncio.subprocess.Process | None = None
        self._tasks: set[asyncio.Task[Any]] = set()
        self.ctx = ProxyContext(
            server_id=server_id,
            transport="stdio",
            to_server=self._write_server,
            to_client=self._write_client,
            spawn=self._spawn,
        )

    # ---------------------------------------------------------------- writers

    def _log(self, direction: str, msg: Any) -> None:
        if self.audit is None:
            return
        k = jsonrpc.kind(msg)
        method = msg.get("method") if isinstance(msg, dict) else None
        msg_id = msg.get("id") if isinstance(msg, dict) else None
        self.audit.log_message(self.ctx.server_id, direction, k, msg, method, msg_id)

    async def _write_server(self, msg: jsonrpc.Message) -> None:
        assert self._child is not None and self._child.stdin is not None
        self._log("c2s", msg)
        data = json.dumps(msg, separators=(",", ":"), ensure_ascii=False).encode() + b"\n"
        async with self._child_lock:
            try:
                self._child.stdin.write(data)
                await self._child.stdin.drain()
            except (BrokenPipeError, ConnectionResetError):
                log.warning("server stdin closed; dropping message")

    async def _write_client(self, msg: jsonrpc.Message) -> None:
        self._log("s2c", msg)
        data = json.dumps(msg, separators=(",", ":"), ensure_ascii=False).encode() + b"\n"
        async with self._stdout_lock:
            try:
                sys.stdout.buffer.write(data)
                sys.stdout.buffer.flush()
            except BrokenPipeError:
                log.warning("client stdout closed; dropping message")

    # ------------------------------------------------------------------ pumps

    def _spawn(self, coro: Any) -> asyncio.Task[Any]:
        """Run a handler without blocking the pump (e.g. a call held for approval)."""
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        task.add_done_callback(_log_task_error)
        return task

    @staticmethod
    def _decode(line: bytes) -> list[Any] | None:
        """Return the messages on one line, or None if it is not JSON.

        A JSON array is a JSON-RPC batch (allowed only in 2025-03-26). It is split
        into single messages so that no tools/call can ride inside a batch past
        the policy unseen.
        """
        try:
            value = json.loads(line)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return None
        return value if isinstance(value, list) else [value]

    async def _pump_client(self, reader: asyncio.StreamReader) -> None:
        while line := await reader.readline():
            if not line.strip():
                continue
            messages = self._decode(line)
            if messages is None:
                log.warning("client sent a non-JSON line; answering with a parse error")
                await self._write_client(jsonrpc.error(None, jsonrpc.PARSE_ERROR, "Parse error"))
                continue
            for msg in messages:
                if jsonrpc.kind(msg) == "invalid":
                    await self._write_client(
                        jsonrpc.error(
                            msg.get("id") if isinstance(msg, dict) else None,
                            jsonrpc.INVALID_REQUEST,
                            "Invalid Request",
                        )
                    )
                    continue
                note_client_message(msg, self.ctx)
                # Handled in order, so notifications stay ordered. An interceptor that
                # must wait (an approval hold) parks that work with ctx.spawn instead.
                await self.interceptor.on_client_message(msg, self.ctx)
        # Client went away: close the server's stdin so it can shut down.
        if self._child and self._child.stdin and not self._child.stdin.is_closing():
            self._child.stdin.close()

    async def _pump_server(self, reader: asyncio.StreamReader) -> None:
        while line := await reader.readline():
            if not line.strip():
                continue
            messages = self._decode(line)
            if messages is None:
                # Servers sometimes print junk to stdout; it would corrupt the client stream.
                log.warning("server wrote a non-JSON line to stdout; dropped: %r", line[:200])
                continue
            for msg in messages:
                if jsonrpc.kind(msg) == "request":
                    self.ctx.pending_from_server[msg["id"]] = PendingRequest(
                        msg["method"], msg.get("params") or {}
                    )
                request = take_pending(msg, self.ctx)
                await self.interceptor.on_server_message(msg, self.ctx, request)

    # -------------------------------------------------------------------- run

    async def run(self) -> int:
        self._child = await asyncio.create_subprocess_exec(
            *self.command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=None,  # inherit: server logs go straight to our stderr
            limit=LINE_LIMIT,
        )
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, self._forward_signal, sig)
            except NotImplementedError:  # pragma: no cover - Windows
                pass

        client_reader = asyncio.StreamReader(limit=LINE_LIMIT)
        await loop.connect_read_pipe(
            lambda: asyncio.StreamReaderProtocol(client_reader), os.fdopen(sys.stdin.fileno(), "rb", 0)
        )
        assert self._child.stdout is not None
        client_task = asyncio.create_task(self._pump_client(client_reader))
        server_task = asyncio.create_task(self._pump_server(self._child.stdout))

        # The session ends when the server's stdout closes (it exited or the client
        # closed its stdin and the server shut down).
        await server_task
        client_task.cancel()
        for task in list(self._tasks):
            task.cancel()
        try:
            return await asyncio.wait_for(self._child.wait(), timeout=5)
        except asyncio.TimeoutError:
            self._child.kill()
            return await self._child.wait()

    def _forward_signal(self, sig: int) -> None:
        if self._child and self._child.returncode is None:
            self._child.send_signal(sig)


def _log_task_error(task: asyncio.Task[Any]) -> None:
    if not task.cancelled() and task.exception() is not None:
        log.error("interceptor task failed", exc_info=task.exception())
