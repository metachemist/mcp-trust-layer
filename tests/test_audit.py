import asyncio
import json
import sqlite3

import pytest

from trustlayer.approvals import DbApprover
from trustlayer.audit import AuditStore


def rec(i, decision="allow"):
    return {"ts": 1000.0 + i, "server": "s", "tool": f"t{i}", "phase": "request", "decision": decision}


def test_chain_verifies_and_detects_tampering(tmp_path):
    db = tmp_path / "a.db"
    store = AuditStore(db)
    for i in range(5):
        store.log_decision(rec(i, "deny" if i == 2 else "allow"))
    assert store.verify() == {"ok": True, "rows": 5, "head": store.latest_decisions()[-1]["hash"]}

    # someone rewrites history: the deny becomes an allow
    raw = sqlite3.connect(db)
    body = json.loads(raw.execute("SELECT body FROM decisions WHERE seq = 3").fetchone()[0])
    body["decision"] = "allow"
    raw.execute("UPDATE decisions SET body = ? WHERE seq = 3", (json.dumps(body),))
    raw.commit()
    v = store.verify()
    assert not v["ok"] and v["bad_seq"] == 3 and "does not match" in v["problem"]


def test_chain_detects_deleted_row(tmp_path):
    db = tmp_path / "a.db"
    store = AuditStore(db)
    for i in range(4):
        store.log_decision(rec(i))
    raw = sqlite3.connect(db)
    raw.execute("DELETE FROM decisions WHERE seq = 2")
    raw.commit()
    v = store.verify()
    assert not v["ok"] and v["bad_seq"] == 3 and "link" in v["problem"]


def test_chain_shared_by_two_writers(tmp_path):
    db = tmp_path / "a.db"
    a, b = AuditStore(db), AuditStore(db)  # two proxy processes on one file
    for i in range(10):
        (a if i % 2 else b).log_decision(rec(i))
    assert a.verify()["ok"] and a.verify()["rows"] == 10


def test_stats_and_feed(tmp_path):
    store = AuditStore(tmp_path / "a.db")
    for i, d in enumerate(["allow", "deny", "deny", "redact"]):
        store.log_decision(rec(i, d))
    assert store.stats() == {"allow": 1, "deny": 2, "redact": 1}
    assert [r["tool"] for r in store.decisions(after_seq=2)] == ["t2", "t3"]


SUMMARY = {"server": "fs", "tool": "write_file", "args_redacted": {"path": "/etc/x"}, "rule": "r"}


async def _answer_later(store, approve, delay=0.1):
    await asyncio.sleep(delay)
    (pending,) = store.pending_approvals()
    assert pending["args_redacted"] == {"path": "/etc/x"}
    assert store.decide_approval(pending["id"], approve)
    assert not store.decide_approval(pending["id"], not approve)  # only once


@pytest.mark.parametrize("approve", [True, False])
async def test_db_approver_answers(tmp_path, approve):
    store = AuditStore(tmp_path / "a.db")
    approver = DbApprover(store, poll_s=0.02)
    answer, _ = await asyncio.gather(approver.ask(SUMMARY, 5), _answer_later(store, approve))
    assert answer is approve and store.pending_approvals() == []


async def test_db_approver_timeout_and_late_click(tmp_path):
    store = AuditStore(tmp_path / "a.db")
    with pytest.raises(TimeoutError):
        await DbApprover(store, poll_s=0.02).ask(SUMMARY, 0.1)
    (row,) = sqlite3.connect(tmp_path / "a.db").execute("SELECT id, status FROM approvals").fetchall()
    assert row[1] == "expired"
    assert not store.decide_approval(row[0], True)  # too late: cannot approve an expired hold


async def test_db_approver_cancel(tmp_path):
    store = AuditStore(tmp_path / "a.db")
    task = asyncio.create_task(DbApprover(store, poll_s=0.02).ask(SUMMARY, 5))
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert sqlite3.connect(tmp_path / "a.db").execute("SELECT status FROM approvals").fetchone()[0] == "cancelled"


def test_many_openers_while_another_process_writes(tmp_path):
    """Concurrency smoke test: many stores open one database while another process writes.

    The 'database is locked' failure that motivated open_db() was seen only under the
    evaluation's heavy load and does not reproduce here; this guards the common path."""
    import subprocess
    import sys
    import threading

    from trustlayer.pinning import PinStore

    db = tmp_path / "a.db"
    AuditStore(db).close()
    writer = subprocess.Popen([sys.executable, "-c", f"""
import sys; sys.path.insert(0, "src")
from trustlayer.audit import AuditStore
s = AuditStore({str(db)!r})
for i in range(400):
    s.log_decision({{"ts": i, "server": "w", "tool": "t", "phase": "request", "decision": "allow"}})
"""])
    errors = []

    def opener():
        try:
            for _ in range(5):
                AuditStore(db).close()
                PinStore(db).close()
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=opener) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert writer.wait(60) == 0
    assert errors == []
    assert AuditStore(db).verify() == {"ok": True, "rows": 400, "head": AuditStore(db).latest_decisions(1)[0]["hash"]}
