"""Small helpers for classifying and building JSON-RPC 2.0 messages.

The proxy works on raw dicts rather than SDK models so that it stays
transparent: anything it does not need to inspect is forwarded byte-for-byte
in meaning, whatever MCP protocol revision the two ends speak.
"""

from __future__ import annotations

from typing import Any, Literal

Message = dict[str, Any]
Kind = Literal["request", "notification", "response", "error", "invalid"]

# JSON-RPC / MCP error codes used by the proxy itself.
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
INTERNAL_ERROR = -32603


def kind(msg: Any) -> Kind:
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        return "invalid"
    if "method" in msg:
        return "request" if "id" in msg else "notification"
    if "id" in msg:
        if "error" in msg:
            return "error"
        if "result" in msg:
            return "response"
    return "invalid"


def result(msg_id: Any, payload: dict[str, Any]) -> Message:
    return {"jsonrpc": "2.0", "id": msg_id, "result": payload}


def error(msg_id: Any, code: int, message: str, data: Any = None) -> Message:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": msg_id, "error": err}


# The first stateless revision. From here on every result carries a resultType.
FIRST_STATELESS_VERSION = "2026-07-28"


def is_stateless(protocol_version: str | None) -> bool:
    # Revisions are ISO dates, so string order is release order.
    return protocol_version is not None and protocol_version >= FIRST_STATELESS_VERSION


def tool_error_result(
    msg_id: Any, text: str, meta: dict[str, Any] | None = None, protocol_version: str | None = None
) -> Message:
    """A tools/call result the model can read: a tool execution error, not a protocol error."""
    payload: dict[str, Any] = {"content": [{"type": "text", "text": text}], "isError": True}
    if is_stateless(protocol_version):
        payload["resultType"] = "complete"
    if meta:
        payload["_meta"] = meta
    return result(msg_id, payload)
