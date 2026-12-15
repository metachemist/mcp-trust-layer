"""Approval through the shared audit database.

The proxy writes a pending row; the dashboard (another process) flips it to
approved or denied; the proxy polls until it changes or the deadline passes.
Going through SQLite means any number of proxies, one per wrapped server, can
share one dashboard with no extra service to run.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

from .audit import AuditStore

log = logging.getLogger("trustlayer.approvals")


class DbApprover:
    channel = "dashboard"

    def __init__(self, store: AuditStore, poll_s: float = 0.2) -> None:
        self.store = store
        self.poll_s = poll_s

    async def ask(self, summary: dict[str, Any], timeout_s: float) -> bool:
        approval_id = self.store.create_approval(summary["server"], summary["tool"], summary, timeout_s)
        log.warning(
            "HOLD %s/%s waiting up to %.0fs for approval on the dashboard (rule %s)",
            summary["server"], summary["tool"], timeout_s, summary.get("rule"),
        )
        deadline = time.monotonic() + timeout_s
        try:
            while True:
                status = self.store.approval_status(approval_id)
                if status == "approved":
                    return True
                if status in ("denied", "expired", "cancelled", None):
                    return False
                if time.monotonic() >= deadline:
                    self.store.close_approval(approval_id, "expired")
                    # A click that landed just before the deadline still counts.
                    if self.store.approval_status(approval_id) == "approved":
                        return True
                    raise TimeoutError
                await asyncio.sleep(self.poll_s)
        except asyncio.CancelledError:
            self.store.close_approval(approval_id, "cancelled")
            raise
