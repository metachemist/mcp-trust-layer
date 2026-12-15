"""Append-only SQLite store for raw messages and (from day 4) decisions.

WAL mode lets the dashboard read while the proxy writes. Secrets must never be
written here: callers pass already-redacted payloads for the decision log, and
the raw message log can be switched off with ``record_messages=False``.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS messages (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         REAL    NOT NULL,
    server     TEXT    NOT NULL,
    direction  TEXT    NOT NULL CHECK (direction IN ('c2s', 's2c', 'proxy2c', 'proxy2s')),
    kind       TEXT    NOT NULL,
    method     TEXT,
    msg_id     TEXT,
    body       TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS messages_msg_id ON messages (server, msg_id);
"""


class AuditStore:
    def __init__(self, path: str | Path, record_messages: bool = True) -> None:
        self.path = str(path)
        self.record_messages = record_messages
        self._lock = threading.Lock()
        self._db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.executescript(SCHEMA)

    def log_message(
        self,
        server: str,
        direction: str,
        kind: str,
        body: Any,
        method: str | None = None,
        msg_id: Any = None,
    ) -> None:
        if not self.record_messages:
            return
        text = body if isinstance(body, str) else json.dumps(body, separators=(",", ":"))
        with self._lock:
            self._db.execute(
                "INSERT INTO messages (ts, server, direction, kind, method, msg_id, body)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    time.time(),
                    server,
                    direction,
                    kind,
                    method,
                    None if msg_id is None else json.dumps(msg_id),
                    text,
                ),
            )

    def close(self) -> None:
        with self._lock:
            self._db.close()
