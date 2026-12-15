"""Dashboard API, its local-only protections, and a real approval end to end."""

import asyncio
import json
import os
import sys

import pytest
from mcp import Client, StdioServerParameters
from starlette.testclient import TestClient

from trustlayer.audit import AuditStore
from trustlayer.dashboard import create_app

TOKEN = "test-token"
LOCAL = "http://127.0.0.1:7420"


@pytest.fixture
def setup(tmp_path):
    db = tmp_path / "audit.db"
    store = AuditStore(db)
    client = TestClient(create_app(str(db), token=TOKEN), base_url=LOCAL)
    return store, client


def _pending(store):
    return store.create_approval("payments", "refund", {"server": "payments", "tool": "refund",
                                 "args_redacted": {"amount": 240}, "rule": "approve-refunds"}, 60)


def test_page_and_api(setup):
    store, client = setup
    store.log_decision({"ts": 1.0, "server": "fs", "tool": "read_file", "phase": "request", "decision": "deny"})
    page = client.get("/")
    assert page.status_code == 200 and TOKEN in page.text
    assert page.headers["x-frame-options"] == "DENY"
    assert client.get("/api/decisions").json()[0]["decision"] == "deny"
    assert client.get("/api/verify").json()["ok"]
    assert client.get("/api/stats").json()["all"] == {"deny": 1}


def test_approve_with_token(setup):
    store, client = setup
    aid = _pending(store)
    r = client.post(f"/api/approvals/{aid}", json={"approve": True},
                    headers={"X-Trustlayer-Token": TOKEN, "Origin": LOCAL})
    assert r.status_code == 200 and store.approval_status(aid) == "approved"
    again = client.post(f"/api/approvals/{aid}", json={"approve": False}, headers={"X-Trustlayer-Token": TOKEN})
    assert again.status_code == 409  # answered once only


@pytest.mark.parametrize(
    "headers, why",
    [
        ({}, "no token: a cross-site form post"),
        ({"X-Trustlayer-Token": "guess"}, "wrong token"),
        ({"X-Trustlayer-Token": TOKEN, "Origin": "https://evil.test"}, "foreign origin"),
        ({"X-Trustlayer-Token": TOKEN, "Origin": "null"}, "sandboxed iframe / file page"),
    ],
)
def test_forged_approvals_refused(setup, headers, why):
    store, client = setup
    aid = _pending(store)
    r = client.post(f"/api/approvals/{aid}", json={"approve": True}, headers=headers)
    assert r.status_code == 403, why
    assert store.approval_status(aid) == "pending"


def test_dns_rebinding_refused(tmp_path):
    client = TestClient(create_app(str(tmp_path / "a.db"), token=TOKEN), base_url="http://evil.test:7420")
    assert client.get("/api/decisions").status_code == 403


def test_bad_body(setup):
    store, client = setup
    aid = _pending(store)
    r = client.post(f"/api/approvals/{aid}", json={"approve": "yes"}, headers={"X-Trustlayer-Token": TOKEN})
    assert r.status_code == 400 and store.approval_status(aid) == "pending"


@pytest.mark.parametrize("approve", [True, False])
async def test_held_refund_runs_only_after_approval(tmp_path, approve):
    db, fx = tmp_path / "audit.db", tmp_path / "fx.jsonl"
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "trustlayer.cli", "run", "--policy", "policies/demo.yaml", "--db", str(db),
              "--", sys.executable, "mock_servers/payments_server.py"],
        env={"PATH": os.environ["PATH"], "SIDE_EFFECTS_LOG": str(fx)},
    )
    store = AuditStore(db)
    dash = TestClient(create_app(str(db), token=TOKEN), base_url=LOCAL)

    async def human():
        for _ in range(100):  # wait for the hold to show up on the dashboard
            pending = dash.get("/api/approvals").json()
            if pending:
                break
            await asyncio.sleep(0.1)
        (p,) = pending
        assert p["tool"] == "refund" and p["args_redacted"]["amount"] == 240 and p["rule"] == "approve-refunds"
        assert not fx.exists() or "refund" not in fx.read_text()  # nothing ran while waiting
        r = dash.post(f"/api/approvals/{p['id']}", json={"approve": approve}, headers={"X-Trustlayer-Token": TOKEN})
        assert r.status_code == 200

    async with Client(params) as c:
        result, _ = await asyncio.gather(
            c.call_tool("refund", {"transaction_id": "tx_1002", "amount": 240}), human())

    ran = fx.exists() and '"refund"' in fx.read_text()
    assert ran is approve and result.is_error is (not approve)
    if not approve:
        assert "denied this call" in result.content[0].text
    last = store.latest_decisions()[-1]
    assert last["approval"]["result"] == ("approved" if approve else "denied")
    assert last["approval"]["channel"] == "dashboard" and store.verify()["ok"]
