"""Local web dashboard: live decision feed, approvals, audit chain status.

Run ``trustlayer dashboard`` next to one or more ``trustlayer run`` proxies
that share the same database file.

The Approve button is a security control, so the app defends it:

* it binds to 127.0.0.1 by default;
* every request must carry a loopback ``Host`` header, which stops DNS
  rebinding (a web page whose domain resolves to 127.0.0.1);
* a POST needs a per-launch random token, sent in the ``X-Trustlayer-Token``
  header. A cross-site page can neither read the token nor send a custom header
  without a CORS preflight, which this app never grants, so it cannot forge an
  approval (CSRF). A POST with a foreign ``Origin`` is refused as well.
"""

from __future__ import annotations

import asyncio
import json
import secrets
import time
from importlib import resources
from typing import Any
from urllib.parse import urlsplit

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from .audit import AuditStore

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def _hostname(authority_or_url: str) -> str | None:
    """Hostname from a Host header ("localhost:7420", "[::1]:7420") or an Origin URL."""
    value = authority_or_url.strip()
    if "://" not in value:
        value = "//" + value
    try:
        return urlsplit(value).hostname
    except ValueError:
        return None


class LocalOnly(BaseHTTPMiddleware):
    def __init__(self, app: Any, token: str) -> None:
        super().__init__(app)
        self.token = token

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        if _hostname(request.headers.get("host", "")) not in LOOPBACK_HOSTS:
            return JSONResponse({"error": "dashboard is local-only"}, status_code=403)
        if request.method not in ("GET", "HEAD"):
            origin = request.headers.get("origin")
            if origin is not None and _hostname(origin) not in LOOPBACK_HOSTS:  # "null" fails too
                return JSONResponse({"error": "cross-origin request refused"}, status_code=403)
            if not secrets.compare_digest(request.headers.get("x-trustlayer-token", ""), self.token):
                return JSONResponse({"error": "missing or wrong token"}, status_code=403)
        response = await call_next(request)
        response.headers["X-Frame-Options"] = "DENY"  # no clickjacking the Approve button
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
            "frame-ancestors 'none'"
        )
        response.headers["Referrer-Policy"] = "no-referrer"
        return response


def create_app(db_path: str, token: str | None = None) -> Starlette:
    token = token or secrets.token_urlsafe(24)
    store = AuditStore(db_path)
    page = resources.files("trustlayer").joinpath("static/dashboard.html").read_text()
    page = page.replace("__TOKEN__", token)

    async def index(request: Request) -> Response:
        return HTMLResponse(page, headers={"Cache-Control": "no-store"})

    async def decisions(request: Request) -> Response:
        after = int(request.query_params.get("after", "0"))
        rows = store.decisions(after) if after else store.latest_decisions(200)
        return JSONResponse(rows)

    async def approvals(request: Request) -> Response:
        return JSONResponse(store.pending_approvals())

    async def decide(request: Request) -> Response:
        try:
            body = await request.json()
            approve = body["approve"]
            if not isinstance(approve, bool):
                raise TypeError
        except Exception:
            return JSONResponse({"error": "body must be {\"approve\": true|false}"}, status_code=400)
        ok = store.decide_approval(request.path_params["approval_id"], approve, by="dashboard")
        if not ok:
            return JSONResponse({"error": "not pending (already answered, expired or unknown)"}, status_code=409)
        return JSONResponse({"ok": True})

    async def verify(request: Request) -> Response:
        return JSONResponse(store.verify())

    async def stats(request: Request) -> Response:
        return JSONResponse({"all": store.stats(), "last_hour": store.stats(time.time() - 3600)})

    async def stream(request: Request) -> Response:
        """Server-sent events: new decisions and the pending-approval list, ~4 times a second."""
        after = int(request.query_params.get("after", "0"))

        async def events():
            nonlocal after
            last_pending = None
            yield "retry: 1000\n\n"
            while not await request.is_disconnected():
                for row in store.decisions(after):
                    after = row["seq"]
                    yield f"event: decision\ndata: {json.dumps(row)}\n\n"
                pending = store.pending_approvals()
                key = [p["id"] for p in pending]
                if key != last_pending:
                    last_pending = key
                    yield f"event: approvals\ndata: {json.dumps(pending)}\n\n"
                await asyncio.sleep(0.25)

        return StreamingResponse(
            events(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
        )

    return Starlette(
        routes=[
            Route("/", index),
            Route("/api/decisions", decisions),
            Route("/api/approvals", approvals),
            Route("/api/approvals/{approval_id}", decide, methods=["POST"]),
            Route("/api/verify", verify),
            Route("/api/stats", stats),
            Route("/api/stream", stream),
        ],
        middleware=[Middleware(LocalOnly, token=token)],
    )


def serve(db_path: str, host: str = "127.0.0.1", port: int = 7420) -> None:
    import uvicorn

    print(f"[trustlayer] dashboard on http://{host}:{port}  (database {db_path})", flush=True)
    uvicorn.run(create_app(db_path), host=host, port=port, log_level="warning")
