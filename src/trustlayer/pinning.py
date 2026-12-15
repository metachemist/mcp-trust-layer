"""Tool definition pinning: detect a tool that changes after it was first trusted.

The first time the proxy sees a tool in a ``tools/list`` result it records a
digest of the parts the model reads (name, title, description, schemas,
annotations). If a later listing shows a different digest, the definition has
changed: the "rug pull" attack, where a server that was reviewed and approved
quietly rewrites a tool's description to steer the model. Pins live in the
audit database, so they survive restarts; ``trustlayer pins approve`` accepts
a change after a human has looked at it.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Literal

PINNED_FIELDS = ("name", "title", "description", "inputSchema", "outputSchema", "annotations")

SCHEMA = """
CREATE TABLE IF NOT EXISTS tool_pins (
    server          TEXT NOT NULL,
    tool            TEXT NOT NULL,
    digest          TEXT NOT NULL,
    definition      TEXT NOT NULL,
    pinned_at       REAL NOT NULL,
    latest_digest   TEXT,
    latest_definition TEXT,
    changed_at      REAL,
    PRIMARY KEY (server, tool)
);
"""

PinStatus = Literal["new", "same", "changed"]


def pinned_view(tool: dict[str, Any]) -> dict[str, Any]:
    return {k: tool[k] for k in PINNED_FIELDS if k in tool}


def tool_digest(tool: dict[str, Any]) -> str:
    canonical = json.dumps(pinned_view(tool), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(canonical.encode()).hexdigest()


class PinStore:
    def __init__(self, path: str | Path) -> None:
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(SCHEMA)

    def check(self, server: str, tool: dict[str, Any]) -> PinStatus:
        """Compare a listed tool with its pin; pin it on first sight (trust on first use)."""
        name = str(tool.get("name", ""))
        digest = tool_digest(tool)
        definition = json.dumps(pinned_view(tool), sort_keys=True)
        with self._lock:
            row = self._db.execute(
                "SELECT digest FROM tool_pins WHERE server = ? AND tool = ?", (server, name)
            ).fetchone()
            if row is None:
                self._db.execute(
                    "INSERT INTO tool_pins (server, tool, digest, definition, pinned_at) VALUES (?, ?, ?, ?, ?)",
                    (server, name, digest, definition, time.time()),
                )
                return "new"
            if row[0] == digest:
                return "same"
            self._db.execute(
                "UPDATE tool_pins SET latest_digest = ?, latest_definition = ?, changed_at = ?"
                " WHERE server = ? AND tool = ?",
                (digest, definition, time.time(), server, name),
            )
            return "changed"

    def approve(self, server: str, tool: str) -> bool:
        """Accept the latest seen definition as the new pin."""
        with self._lock:
            cur = self._db.execute(
                "UPDATE tool_pins SET digest = latest_digest, definition = latest_definition,"
                " pinned_at = ?, latest_digest = NULL, latest_definition = NULL, changed_at = NULL"
                " WHERE server = ? AND tool = ? AND latest_digest IS NOT NULL",
                (time.time(), server, tool),
            )
            return cur.rowcount > 0

    def reset(self, server: str | None = None) -> int:
        with self._lock:
            if server is None:
                return self._db.execute("DELETE FROM tool_pins").rowcount
            return self._db.execute("DELETE FROM tool_pins WHERE server = ?", (server,)).rowcount

    def list(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT server, tool, digest, pinned_at, latest_digest, latest_definition, definition"
                " FROM tool_pins ORDER BY server, tool"
            ).fetchall()
        return [
            {
                "server": r[0],
                "tool": r[1],
                "digest": r[2],
                "pinned_at": r[3],
                "changed": r[4] is not None,
                "latest_definition": json.loads(r[5]) if r[5] else None,
                "definition": json.loads(r[6]),
            }
            for r in rows
        ]

    def close(self) -> None:
        with self._lock:
            self._db.close()
