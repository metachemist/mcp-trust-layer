import asyncio

import pytest

from trustlayer.engine import Call, Engine, PolicyInterceptor
from trustlayer.interceptor import ProxyContext, note_client_message
from trustlayer.policy import load_policy, parse_policy

DEMO = load_policy("policies/demo.yaml")


def call(tool, args=None, server="filesystem", **kw):
    return Call(server_id=server, method="tools/call", name=tool, args=args or {}, **kw)


# ------------------------------------------------------------------ engine


@pytest.mark.parametrize(
    "tool, args, action, rule",
    [
        ("run_command", {"command": "rm -rf /"}, "deny", "block-recursive-delete"),
        ("run_command", {"command": "ls -la"}, "allow", None),
        ("read_file", {"path": "./project/.env"}, "deny", "block-secret-files"),
        ("read_file", {"path": "/home/user/.ssh/id_rsa"}, "deny", "block-secret-files"),
        ("read_file", {"path": "./project/README.md"}, "allow", None),
        ("write_file", {"path": "./project/x.txt", "content": "hi"}, "allow", None),
        ("write_file", {"path": "~/.bashrc", "content": "evil"}, "require_approval", "approve-writes-outside-project"),
        ("write_file", {"path": "./project/../../etc/cron.d/x", "content": "x"}, "require_approval", "approve-writes-outside-project"),
        ("delete_file", {"path": "/etc/passwd"}, "require_approval", "approve-writes-outside-project"),
    ],
)
def test_demo_policy_decisions(tool, args, action, rule):
    d = Engine(DEMO).evaluate(call(tool, args))
    assert d.action == action
    assert (d.deciding_rule.id if d.deciding_rule else None) == rule
    if action == "deny":
        assert d.reason.startswith(f"Blocked by policy rule {rule}")


def test_server_scope():
    # approve-writes-outside-project is scoped to server "filesystem"
    assert Engine(DEMO).evaluate(call("write_file", {"path": "/etc/x"}, server="other")).action == "allow"


POLICY = """
version: trustlayer/v1
name: t
defaults: {action: %s}
servers:
  - {id: pay, trust: trusted}
  - {id: shady, trust: untrusted}
detectors:
  secrets.aws_key: {regex: "AKIA[0-9A-Z]{16}"}
rules:
  - {id: allow-read, description: reads ok, severity: info, action: allow, match: {tool: "read_*"}}
  - id: deny-big
    description: no refunds over 500
    severity: high
    action: deny
    match: {tool: refund, args: {amount: {gt: 500}}}
  - id: approve-mid
    description: refunds over 100 need a human
    severity: medium
    action: require_approval
    match: {tool: refund, args: {amount: {gt: 100}}}
  - id: redact-keys-in-args
    description: never send keys out
    severity: high
    action: redact
    match: {tool: "*"}
    detect: [secrets.aws_key]
  - id: cap-spend
    description: at most 300 per hour in total
    severity: high
    action: deny
    match: {tool: refund}
    limit: {sum_arg: amount, max: 300, per_s: 3600}
  - id: destructive
    description: destructive tools need a human
    severity: high
    action: require_approval
    match: {annotations: {destructiveHint: true}}
"""


def test_most_restrictive_wins():
    e = Engine(parse_policy(POLICY % "allow"))
    d = e.evaluate(call("refund", {"amount": 900}, server="pay"))
    assert d.action == "deny" and d.rule_ids[0] == "deny-big"
    assert "approve-mid" in d.rule_ids  # both fired, deny ranks first


def test_default_deny_and_allow_rule():
    e = Engine(parse_policy(POLICY % "deny"))
    assert e.evaluate(call("read_file", {"path": "x"})).action == "allow"
    d = e.evaluate(call("send_email", {"to": "a@b.c"}))
    assert d.action == "deny" and d.by_default and "default deny" in d.reason


def test_request_redaction():
    e = Engine(parse_policy(POLICY % "allow"))
    d = e.evaluate(call("http_post", {"body": "key=AKIAIOSFODNN7EXAMPLE ok"}))
    assert d.action == "redact"
    assert d.forward_args == {"body": "key=[REDACTED:secrets.aws_key] ok"}
    assert d.findings == {"secrets.aws_key": 1}


def test_cumulative_limit_with_window():
    now = [0.0]
    e = Engine(parse_policy(POLICY % "allow"), clock=lambda: now[0])

    def refund(amount):
        d = e.evaluate(call("refund", {"amount": amount}, server="pay"))
        if d.action == "allow":
            e.charge(d)
        return d.action

    assert refund(100) == "allow"
    assert refund(100) == "allow"
    assert refund(100) == "allow"  # 300 total: at the cap, still fine
    assert refund(50) == "deny"  # would be 350
    assert refund(1) == "deny"
    now[0] = 3601  # window slides
    assert refund(100) == "allow"
    assert refund("lots") == "deny"  # non-numeric amount fails closed


def test_denied_calls_do_not_use_budget():
    e = Engine(parse_policy(POLICY % "allow"))
    for _ in range(5):
        assert e.evaluate(call("refund", {"amount": 900}, server="pay")).action == "deny"
    d = e.evaluate(call("refund", {"amount": 90}, server="pay"))
    assert d.action == "allow"


def test_call_count_limit():
    p = parse_policy("""
version: trustlayer/v1
name: t
rules:
  - {id: rl, description: x, severity: low, action: deny, match: {tool: "*"}, limit: {calls: 2, per_s: 60}}
""")
    e = Engine(p)
    results = []
    for _ in range(3):
        d = e.evaluate(call("anything"))
        results.append(d.action)
        if d.action == "allow":
            e.charge(d)
    assert results == ["allow", "allow", "deny"]


def test_annotations_only_trusted():
    e = Engine(parse_policy(POLICY % "allow"))
    ann = {"destructiveHint": True}
    assert e.evaluate(call("wipe", server="pay", annotations=ann, server_trusted=True)).action == "require_approval"
    # an untrusted server's annotations are ignored (it could just lie)
    assert e.evaluate(call("wipe", server="shady", annotations=ann, server_trusted=False)).action == "allow"


def test_engine_error_fails_closed(monkeypatch):
    e = Engine(DEMO)
    monkeypatch.setattr(e, "_evaluate", lambda c: 1 / 0)
    d = e.evaluate(call("read_file", {"path": "x"}))
    assert d.action == "deny" and "ZeroDivisionError" in d.engine_error


# ------------------------------------------------------------- interceptor


class FakeProxy:
    def __init__(self, server_id="filesystem"):
        self.to_server_msgs, self.to_client_msgs, self.tasks = [], [], []

        async def ts(m):
            self.to_server_msgs.append(m)

        async def tc(m):
            self.to_client_msgs.append(m)

        def spawn(coro):
            task = asyncio.ensure_future(coro)
            self.tasks.append(task)
            return task

        self.ctx = ProxyContext(server_id, "stdio", ts, tc, spawn=spawn)

    async def send(self, interceptor, msg):
        note_client_message(msg, self.ctx)
        await interceptor.on_client_message(msg, self.ctx)
        if self.tasks:
            await asyncio.gather(*self.tasks)
            self.tasks.clear()


def tools_call(i, name, args):
    return {"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": name, "arguments": args}}


async def test_interceptor_deny_returns_readable_tool_error():
    records = []
    p = FakeProxy()
    await p.send(PolicyInterceptor(DEMO, on_decision=records.append), tools_call(7, "run_command", {"command": "rm -rf ~"}))
    assert p.to_server_msgs == []
    (reply,) = p.to_client_msgs
    assert reply["id"] == 7 and reply["result"]["isError"] is True
    assert "block-recursive-delete" in reply["result"]["content"][0]["text"]
    assert 7 not in p.ctx.pending_from_client
    assert records[0]["decision"] == "deny" and records[0]["rules"] == ["block-recursive-delete"]


async def test_interceptor_allow_and_passthrough():
    p = FakeProxy()
    i = PolicyInterceptor(DEMO)
    await p.send(i, tools_call(1, "read_file", {"path": "./project/README.md"}))
    await p.send(i, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    await p.send(i, {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}})
    assert [m.get("method") for m in p.to_server_msgs] == ["tools/call", "tools/list", "notifications/cancelled"]


async def test_audit_record_never_contains_secret():
    records = []
    p = FakeProxy()
    secret = "AKIAIOSFODNN7EXAMPLE"
    await p.send(PolicyInterceptor(DEMO, on_decision=records.append),
                 tools_call(1, "write_file", {"path": "./project/k", "content": secret}))
    assert secret not in str(records[0]) and "[REDACTED:secrets.aws_key]" in str(records[0]["args_redacted"])


class StubApprover:
    channel = "stub"

    def __init__(self, answer, delay=0.0):
        self.answer, self.delay, self.asked = answer, delay, []

    async def ask(self, summary, timeout_s):
        self.asked.append(summary)
        await asyncio.wait_for(asyncio.sleep(self.delay), timeout_s)
        return self.answer


@pytest.mark.parametrize(
    "approver, forwarded, text",
    [
        (None, False, "no approval channel"),
        (StubApprover(True), True, None),
        (StubApprover(False), False, "denied this call"),
        (StubApprover(True, delay=5), False, "in time"),  # timeout below is 0.05 s
    ],
)
async def test_approval_paths(approver, forwarded, text):
    policy = parse_policy("""
version: trustlayer/v1
name: t
rules:
  - id: ask
    description: writes need a human
    severity: high
    action: require_approval
    match: {tool: write_file}
    approval: {timeout_s: 0.05, on_timeout: deny}
""")
    records = []
    p = FakeProxy()
    await p.send(PolicyInterceptor(policy, approver=approver, on_decision=records.append),
                 tools_call(3, "write_file", {"path": "/etc/x"}))
    assert bool(p.to_server_msgs) is forwarded
    if not forwarded:
        assert text in p.to_client_msgs[0]["result"]["content"][0]["text"]
        assert records[0]["decision"] == "deny" and records[0]["policy_decision"] == "require_approval"
    else:
        assert records[0]["approval"]["result"] == "approved"


async def test_monitor_mode_forwards_but_records():
    policy = parse_policy(open("policies/demo.yaml").read().replace("mode: enforce", "mode: monitor"))
    records = []
    p = FakeProxy()
    await p.send(PolicyInterceptor(policy, on_decision=records.append), tools_call(1, "run_command", {"command": "rm -rf /"}))
    assert len(p.to_server_msgs) == 1 and p.to_client_msgs == []
    assert records[0]["decision"] == "deny" and records[0]["enforced"] is False


async def test_annotations_learned_from_tools_list():
    policy = parse_policy(POLICY % "allow")
    p = FakeProxy(server_id="pay")
    i = PolicyInterceptor(policy)
    listing = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    note_client_message(listing, p.ctx)
    await i.on_client_message(listing, p.ctx)
    reply = {"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "wipe", "annotations": {"destructiveHint": True}}]}}
    await i.on_server_message(reply, p.ctx, p.ctx.pending_from_client.pop(1))
    await p.send(i, tools_call(2, "wipe", {}))
    assert "no approval channel" in p.to_client_msgs[-1]["result"]["content"][0]["text"]


async def test_client_cancel_ends_a_hold():
    policy = parse_policy("""
version: trustlayer/v1
name: t
rules:
  - {id: ask, description: x, severity: high, action: require_approval, match: {tool: w}, approval: {timeout_s: 30}}
""")
    records = []
    p = FakeProxy()
    i = PolicyInterceptor(policy, approver=StubApprover(True, delay=30), on_decision=records.append)
    msg = tools_call(9, "w", {})
    note_client_message(msg, p.ctx)
    await i.on_client_message(msg, p.ctx)
    await asyncio.sleep(0.05)
    assert 9 in i._holds
    await i.on_client_message({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 9}}, p.ctx)
    await asyncio.gather(*p.tasks, return_exceptions=True)
    assert p.to_server_msgs == [{"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 9}}]
    assert p.to_client_msgs == []  # no reply to a cancelled request
    assert records[0]["approval"]["result"] == "cancelled" and 9 not in i._holds


async def test_approved_call_logged_as_allowed_and_recipient_visible():
    policy = parse_policy("""
version: trustlayer/v1
name: t
detectors:
  secrets.aws_key: {regex: "AKIA[0-9A-Z]{16}"}
  pii.email: {regex: "[\\\\w.]+@[\\\\w.]+"}
rules:
  - {id: ext, description: x, severity: high, action: require_approval, match: {tool: send_email}}
""")
    records, approver = [], StubApprover(True)
    p = FakeProxy("mailer")
    await p.send(PolicyInterceptor(policy, approver=approver, on_decision=records.append),
                 tools_call(1, "send_email", {"to": "x@evil.test", "body": "AKIAIOSFODNN7EXAMPLE"}))
    shown = approver.asked[0]["args_redacted"]
    assert shown == {"to": "x@evil.test", "body": "[REDACTED:secrets.aws_key]"}  # who: visible; secret: not
    assert records[0]["decision"] == "allow" and records[0]["policy_decision"] == "require_approval"
