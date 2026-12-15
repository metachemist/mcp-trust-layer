"""Append-only SQLite audit store: decisions (hash-chained), approvals, raw messages.

Several processes share one database file: each ``trustlayer run`` proxy
writes to it and the dashboard reads it and answers approvals. WAL mode lets
readers and the writer work at the same time, and ``BEGIN IMMEDIATE`` makes
each chain append atomic across processes.

Tamper evidence: every decision row stores ``hash = sha256(prev_hash + body)``,
so editing or deleting a row in the middle breaks every later hash and
``trustlayer verify`` reports the first broken row. Truncating the newest rows
cannot be detected from the file alone; exporting the latest hash elsewhere
(an "anchor") closes that gap and is listed as future work.

Secrets must never be written here: decision records carry redacted arguments
only, and the raw message log is off unless ``record_messages`` is set.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

GENESIS = "0" * 64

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

CREATE TABLE IF NOT EXISTS decisions (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         REAL    NOT NULL,
    server     TEXT    NOT NULL,
    tool       TEXT    NOT NULL,
    phase      TEXT    NOT NULL,
    decision   TEXT    NOT NULL,
    body       TEXT    NOT NULL,   -- canonical JSON of the full record
    prev_hash  TEXT    NOT NULL,
    hash       TEXT    NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS decisions_ts ON decisions (ts);

CREATE TABLE IF NOT EXISTS approvals (
    id          TEXT PRIMARY KEY,
    created     REAL NOT NULL,
    expires     REAL NOT NULL,
    server      TEXT NOT NULL,
    tool        TEXT NOT NULL,
    request     TEXT NOT NULL,     -- JSON: redacted args, rules, reason
    status      TEXT NOT NULL DEFAULT 'pending'
                CHECK (status IN ('pending', 'approved', 'denied', 'expired', 'cancelled')),
    decided_at  REAL,
    decided_by  TEXT
);
CREATE INDEX IF NOT EXISTS approvals_status ON approvals (status, created);
"""


_TABLE = re.compile(r"CREATE TABLE IF NOT EXISTS (\w+)")


def open_db(path: str | Path, schema: str, attempts: int = 60) -> sqlite3.Connection:
    """Open a database shared by several processes (proxies, dashboard).

    Switching to WAL and running CREATE statements need a write lock, which
    another process may hold at that moment; doing them on every open made
    proxies that start together fail with "database is locked". So they run
    only when needed, and a locked database is retried with back-off.
    """
    db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None, timeout=30)
    db.execute("PRAGMA busy_timeout=30000")
    for attempt in range(attempts):
        try:
            if db.execute("PRAGMA journal_mode").fetchone()[0].lower() != "wal":
                db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=NORMAL")
            have = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
            if not set(_TABLE.findall(schema)) <= have:
                db.executescript(schema)
            return db
        except sqlite3.OperationalError as exc:
            if "locked" not in str(exc) and "busy" not in str(exc) or attempt == attempts - 1:
                raise
            time.sleep(min(0.5, 0.02 * (attempt + 1)))
    raise AssertionError("unreachable")


def canonical(record: dict[str, Any]) -> str:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def chain_hash(prev_hash: str, body: str) -> str:
    return hashlib.sha256((prev_hash + "\n" + body).encode()).hexdigest()


class AuditStore:
    def __init__(self, path: str | Path, record_messages: bool = False) -> None:
        self.path = str(path)
        self.record_messages = record_messages
        self._lock = threading.Lock()
        self._db = open_db(self.path, SCHEMA)

    @contextmanager
    def _write(self) -> Iterator[sqlite3.Connection]:
        """A write transaction that holds the database lock from its first statement."""
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield self._db
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            else:
                self._db.execute("COMMIT")

    # ----------------------------------------------------------- messages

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
                (time.time(), server, direction, kind, method,
                 None if msg_id is None else json.dumps(msg_id), text),
            )

    # ---------------------------------------------------------- decisions

    def log_decision(self, record: dict[str, Any]) -> str:
        """Append one decision to the hash chain; returns its hash."""
        body = canonical(record)
        with self._write() as db:
            row = db.execute("SELECT hash FROM decisions ORDER BY seq DESC LIMIT 1").fetchone()
            prev = row[0] if row else GENESIS
            digest = chain_hash(prev, body)
            db.execute(
                "INSERT INTO decisions (ts, server, tool, phase, decision, body, prev_hash, hash)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (record.get("ts", time.time()), record.get("server", ""), record.get("tool", ""),
                 record.get("phase", "request"), record.get("decision", ""), body, prev, digest),
            )
        return digest

    def decisions(self, after_seq: int = 0, limit: int = 500) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT seq, body, hash FROM decisions WHERE seq > ? ORDER BY seq LIMIT ?",
                (after_seq, limit),
            ).fetchall()
        return [{"seq": seq, "hash": h, **json.loads(body)} for seq, body, h in rows]

    def latest_decisions(self, limit: int = 200) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT seq, body, hash FROM decisions ORDER BY seq DESC LIMIT ?", (limit,)
            ).fetchall()
        return [{"seq": seq, "hash": h, **json.loads(body)} for seq, body, h in reversed(rows)]

    def verify(self) -> dict[str, Any]:
        """Recompute the chain. Reports the first row whose hash or link is wrong."""
        prev = GENESIS
        count = 0
        with self._lock:
            rows = self._db.execute("SELECT seq, body, prev_hash, hash FROM decisions ORDER BY seq").fetchall()
        for seq, body, prev_hash, digest in rows:
            if prev_hash != prev:
                return {"ok": False, "rows": count, "bad_seq": seq, "problem": "link to previous row is broken"}
            if chain_hash(prev_hash, body) != digest:
                return {"ok": False, "rows": count, "bad_seq": seq, "problem": "row content does not match its hash"}
            prev = digest
            count += 1
        return {"ok": True, "rows": count, "head": prev}

    def stats(self, since: float = 0.0) -> dict[str, int]:
        with self._lock:
            rows = self._db.execute(
                "SELECT decision, COUNT(*) FROM decisions WHERE ts >= ? AND phase = 'request' GROUP BY decision",
                (since,),
            ).fetchall()
        return {d: n for d, n in rows}

    # ---------------------------------------------------------- approvals

    def create_approval(self, server: str, tool: str, request: dict[str, Any], timeout_s: float) -> str:
        approval_id = uuid.uuid4().hex
        now = time.time()
        with self._write() as db:
            db.execute(
                "INSERT INTO approvals (id, created, expires, server, tool, request) VALUES (?, ?, ?, ?, ?, ?)",
                (approval_id, now, now + timeout_s, server, tool, canonical(request)),
            )
        return approval_id

    def approval_status(self, approval_id: str) -> str | None:
        with self._lock:
            row = self._db.execute("SELECT status FROM approvals WHERE id = ?", (approval_id,)).fetchone()
        return row[0] if row else None

    def decide_approval(self, approval_id: str, approve: bool, by: str = "dashboard") -> bool:
        """Answer a pending approval. Only a pending, unexpired one can be answered, once."""
        with self._write() as db:
            cur = db.execute(
                "UPDATE approvals SET status = ?, decided_at = ?, decided_by = ?"
                " WHERE id = ? AND status = 'pending' AND expires > ?",
                ("approved" if approve else "denied", time.time(), by, approval_id, time.time()),
            )
            return cur.rowcount == 1

    def close_approval(self, approval_id: str, status: str) -> None:
        """Mark a still-pending approval expired or cancelled (the proxy stopped waiting)."""
        with self._write() as db:
            db.execute(
                "UPDATE approvals SET status = ?, decided_at = ? WHERE id = ? AND status = 'pending'",
                (status, time.time(), approval_id),
            )

    def pending_approvals(self) -> list[dict[str, Any]]:
        now = time.time()
        with self._lock:
            rows = self._db.execute(
                "SELECT id, created, expires, server, tool, request FROM approvals"
                " WHERE status = 'pending' AND expires > ? ORDER BY created",
                (now,),
            ).fetchall()
        return [
            {"id": r[0], "created": r[1], "expires": r[2], "server": r[3], "tool": r[4], **json.loads(r[5])}
            for r in rows
        ]

    def close(self) -> None:
        with self._lock:
            self._db.close()
