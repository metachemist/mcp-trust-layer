"""Policy engine and the interceptor that enforces it.

For every guarded request the engine runs each runtime rule whose ``match``
fits, then picks the most restrictive action among the rules that fired:
deny > require_approval > redact > allow. If no rule fires, the policy's
``defaults.action`` applies. If the engine itself raises, the call gets
``defaults.on_engine_error`` (deny unless the policy says otherwise).

A deny is returned to the model as a normal tool result with ``isError: true``
naming the rule, so the model can read it and adjust; JSON-RPC errors are kept
for malformed requests.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import logging
import time
from collections import Counter, deque
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any, Awaitable, Callable, Protocol

from . import jsonrpc
from .conditions import args_hold, lookup, as_number
from .detectors import redact, scan
from .interceptor import PendingRequest, ProxyContext
from .policy import ACTION_ORDER, Action, InList, Policy, Rule

log = logging.getLogger("trustlayer.engine")

# Requests the engine judges. Everything else (discovery, pings, notifications) passes.
GUARDED_METHODS = {"tools/call", "resources/read", "prompts/get"}
DECISION_META_KEY = "dev.trustlayer/decision"


@dataclass
class Call:
    """One guarded request, normalized."""

    server_id: str
    method: str
    name: str  # tool name, resource URI or prompt name
    args: dict[str, Any]
    annotations: dict[str, Any] = field(default_factory=dict)
    server_trusted: bool = False


@dataclass
class Decision:
    action: Action
    rules: list[Rule] = field(default_factory=list)  # rules that fired, most restrictive first
    reason: str = ""
    forward_args: dict[str, Any] | None = None  # rewritten arguments when redaction applied
    findings: Counter[str] = field(default_factory=Counter)  # detector name -> matches redacted
    by_default: bool = False
    engine_error: str | None = None
    # (rule id, amount) to charge against limits if the call is actually forwarded
    limit_charges: list[tuple[str, float]] = field(default_factory=list)

    @property
    def rule_ids(self) -> list[str]:
        return [r.id for r in self.rules]

    @property
    def deciding_rule(self) -> Rule | None:
        return next((r for r in self.rules if r.action == self.action), None)


class Engine:
    def __init__(self, policy: Policy, clock: Callable[[], float] = time.monotonic) -> None:
        self.policy = policy
        self.clock = clock
        # rule id -> recent (timestamp, amount) charges, for limit rules
        self._usage: dict[str, deque[tuple[float, float]]] = {}

    # ------------------------------------------------------------- evaluate

    def evaluate(self, call: Call) -> Decision:
        try:
            return self._evaluate(call)
        except Exception as exc:  # fail closed (or open, if the policy says so)
            log.exception("policy engine failed")
            action = self.policy.defaults.on_engine_error
            return Decision(
                action=action,
                reason="Blocked: the policy engine failed while checking this call."
                if action == "deny"
                else "",
                engine_error=f"{type(exc).__name__}: {exc}",
            )

    def _evaluate(self, call: Call) -> Decision:
        fired: list[Rule] = []
        redact_rules: list[Rule] = []
        charges: list[tuple[str, float]] = []

        for rule in self.policy.runtime_rules("request"):
            if not self._matches(rule, call):
                continue
            if rule.detect:
                dets = self._detectors(rule)
                if not scan(call.args, dets):
                    continue
            if rule.limit is not None:
                amount = self._limit_amount(rule, call)
                if not self._limit_exceeded(rule, amount):
                    charges.append((rule.id, amount))
                    continue  # within the limit: this rule does not fire
            fired.append(rule)
            if rule.action == "redact":
                redact_rules.append(rule)

        if not fired:
            return Decision(
                action=self.policy.defaults.action,
                reason="Blocked: not allowed by policy (default deny)."
                if self.policy.defaults.action == "deny"
                else "",
                by_default=True,
                limit_charges=charges,
            )

        fired.sort(key=lambda r: ACTION_ORDER.index(r.action))
        action = fired[0].action
        decision = Decision(action=action, rules=fired, limit_charges=charges)

        if action == "deny":
            decision.reason = deny_message(fired[0])
        elif action == "require_approval":
            decision.reason = fired[0].message or fired[0].description

        if redact_rules and action in ("redact", "require_approval", "allow"):
            dets = {}
            for rule in redact_rules:
                dets.update(self._detectors(rule))
            decision.forward_args, decision.findings = redact(call.args, dets)
        return decision

    def _matches(self, rule: Rule, call: Call) -> bool:
        m = rule.match
        method = m.method or "tools/call"
        if not fnmatchcase(call.method, method):
            return False
        if m.server is not None and not fnmatchcase(call.server_id, m.server):
            return False
        if m.tool is not None:
            if isinstance(m.tool, InList):
                if call.name not in m.tool.in_:
                    return False
            elif not fnmatchcase(call.name, m.tool):
                return False
        if m.annotations:
            # Annotations are server-supplied hints, untrusted unless the server is.
            if not call.server_trusted:
                return False
            if any(call.annotations.get(k) != v for k, v in m.annotations.items()):
                return False
        return args_hold(m.args, call.args)

    def _detectors(self, rule: Rule):
        return {n: self.policy.detectors[n] for n in rule.detect if n in self.policy.detectors}

    # --------------------------------------------------------------- limits

    def _limit_amount(self, rule: Rule, call: Call) -> float:
        assert rule.limit is not None
        if rule.limit.sum_arg is None:
            return 1.0
        value = lookup(call.args, rule.limit.sum_arg)
        number = as_number(value)
        # A missing or non-numeric amount cannot be summed safely: count it as over the cap.
        return number if number is not None else float("inf")

    def _window(self, rule: Rule) -> deque[tuple[float, float]]:
        assert rule.limit is not None
        q = self._usage.setdefault(rule.id, deque())
        if rule.limit.per_s is not None:
            cutoff = self.clock() - rule.limit.per_s
            while q and q[0][0] <= cutoff:
                q.popleft()
        return q

    def _limit_exceeded(self, rule: Rule, amount: float) -> bool:
        assert rule.limit is not None
        used = sum(a for _, a in self._window(rule))
        cap = float(rule.limit.calls) if rule.limit.calls is not None else float(rule.limit.max)  # type: ignore[arg-type]
        return used + amount > cap

    def charge(self, decision: Decision) -> None:
        """Record a forwarded call against the limits it counts toward."""
        now = self.clock()
        for rule_id, amount in decision.limit_charges:
            self._usage.setdefault(rule_id, deque()).append((now, amount))


def deny_message(rule: Rule) -> str:
    base = f"Blocked by policy rule {rule.id}"
    return f"{base}: {rule.message}" if rule.message else f"{base}: {rule.description}."


# ---------------------------------------------------------------- approval


class Approver(Protocol):
    """A channel that asks a human. Returns True (approve), False (deny) or None (no answer)."""

    async def ask(self, call: Call, decision: Decision, ctx: ProxyContext) -> bool | None: ...


DecisionSink = Callable[[dict[str, Any]], None]


# ------------------------------------------------------------- interceptor


class PolicyInterceptor:
    def __init__(
        self,
        policy: Policy,
        approver: Approver | None = None,
        on_decision: DecisionSink | None = None,
        engine: Engine | None = None,
    ) -> None:
        self.policy = policy
        self.engine = engine or Engine(policy)
        self.approver = approver
        self.on_decision = on_decision
        self.monitor = policy.defaults.mode == "monitor"
        # server id -> tool name -> tool definition, from tools/list results
        self.tools: dict[str, dict[str, dict[str, Any]]] = {}

    # ---------------------------------------------------------- client side

    async def on_client_message(self, msg: jsonrpc.Message, ctx: ProxyContext) -> None:
        if jsonrpc.kind(msg) != "request" or msg.get("method") not in GUARDED_METHODS:
            await ctx.to_server(msg)
            return

        started = time.perf_counter()
        call = self._call(msg, ctx)
        decision = self.engine.evaluate(call)
        proxy_ms = (time.perf_counter() - started) * 1000

        if self.monitor:
            self._record(call, decision, ctx, proxy_ms, enforced=False)
            self.engine.charge(decision)
            await ctx.to_server(msg)
            return

        if decision.action == "deny":
            self._record(call, decision, ctx, proxy_ms)
            await self._refuse(msg, ctx, decision.reason, decision)
        elif decision.action == "require_approval":
            # Hold in the background so other traffic keeps flowing while a human decides.
            ctx.spawn(self._hold(msg, call, decision, ctx, started))
        else:
            self._record(call, decision, ctx, proxy_ms)
            self.engine.charge(decision)
            await ctx.to_server(self._rewrite(msg, decision))

    async def _hold(
        self, msg: jsonrpc.Message, call: Call, decision: Decision, ctx: ProxyContext, started: float
    ) -> None:
        rule = decision.deciding_rule
        assert rule is not None and rule.approval is not None
        approval: dict[str, Any] = {"timeout_s": rule.approval.timeout_s}
        wait_start = time.perf_counter()
        if self.approver is None:
            answer: bool | None = False
            approval.update(channel="none", result="no_channel")
        else:
            try:
                answer = await asyncio.wait_for(
                    self.approver.ask(call, decision, ctx), timeout=rule.approval.timeout_s
                )
                approval.update(result={True: "approved", False: "denied", None: "no_answer"}[answer])
            except asyncio.TimeoutError:
                answer = rule.approval.on_timeout == "allow"
                approval.update(result=f"timeout_{rule.approval.on_timeout}")
            except Exception as exc:  # the approval channel broke: treat as no
                log.exception("approval channel failed")
                answer = False
                approval.update(result="error", error=str(exc))
            approval["channel"] = getattr(self.approver, "channel", type(self.approver).__name__)
        approval["wait_ms"] = round((time.perf_counter() - wait_start) * 1000, 1)
        proxy_ms = (time.perf_counter() - started) * 1000 - approval["wait_ms"]

        if answer:
            self._record(call, decision, ctx, proxy_ms, approval=approval)
            self.engine.charge(decision)
            await ctx.to_server(self._rewrite(msg, decision))
        else:
            if approval.get("result") == "no_channel":
                reason = (
                    f"Blocked by policy rule {rule.id}: this call needs human approval "
                    "and no approval channel is available."
                )
            elif str(approval.get("result", "")).startswith("timeout"):
                reason = f"Blocked by policy rule {rule.id}: no human approved this call in time."
            else:
                reason = f"Blocked by policy rule {rule.id}: a human reviewer denied this call."
            self._record(call, decision, ctx, proxy_ms, approval=approval, final_action="deny")
            await self._refuse(msg, ctx, reason, decision)

    async def _refuse(
        self, msg: jsonrpc.Message, ctx: ProxyContext, reason: str, decision: Decision
    ) -> None:
        ctx.pending_from_client.pop(msg["id"], None)  # the server will never answer this one
        meta = {DECISION_META_KEY: {"action": "deny", "rules": decision.rule_ids}}
        if msg["method"] == "tools/call":
            await ctx.to_client(
                jsonrpc.tool_error_result(msg["id"], reason, meta, ctx.protocol_version)
            )
        else:
            # resources/read and prompts/get have no isError result shape.
            await ctx.to_client(jsonrpc.error(msg["id"], jsonrpc.INVALID_REQUEST, reason, meta))

    @staticmethod
    def _rewrite(msg: jsonrpc.Message, decision: Decision) -> jsonrpc.Message:
        if decision.forward_args is None:
            return msg
        out = copy.deepcopy(msg)
        out["params"]["arguments"] = decision.forward_args
        return out

    def _call(self, msg: jsonrpc.Message, ctx: ProxyContext) -> Call:
        params = msg.get("params") or {}
        method = msg["method"]
        if method == "tools/call":
            name, args = params.get("name", ""), params.get("arguments") or {}
        elif method == "resources/read":
            name, args = params.get("uri", ""), {"uri": params.get("uri", "")}
        else:
            name, args = params.get("name", ""), params.get("arguments") or {}
        if not isinstance(args, dict):
            args = {"_": args}
        server = self.policy.server(ctx.server_id)
        tool = self.tools.get(ctx.server_id, {}).get(name, {})
        return Call(
            server_id=ctx.server_id,
            method=method,
            name=str(name),
            args=args,
            annotations=tool.get("annotations") or {},
            server_trusted=server is not None and server.trust == "trusted",
        )

    # ---------------------------------------------------------- server side

    async def on_server_message(
        self, msg: jsonrpc.Message, ctx: ProxyContext, request: PendingRequest | None
    ) -> None:
        if request is not None and request.method == "tools/list" and jsonrpc.kind(msg) == "response":
            tools = (msg.get("result") or {}).get("tools") or []
            known = self.tools.setdefault(ctx.server_id, {})
            for tool in tools:
                if isinstance(tool, dict) and "name" in tool:
                    known[tool["name"]] = tool
        await ctx.to_client(msg)

    # --------------------------------------------------------------- record

    def _record(
        self,
        call: Call,
        decision: Decision,
        ctx: ProxyContext,
        proxy_ms: float,
        *,
        enforced: bool = True,
        approval: dict[str, Any] | None = None,
        final_action: Action | None = None,
    ) -> None:
        action = final_action or decision.action
        args_redacted, _ = redact(call.args, self.policy.detectors)
        record: dict[str, Any] = {
            "ts": time.time(),
            "server": call.server_id,
            "transport": ctx.transport,
            "protocol_version": ctx.protocol_version,
            "client": ctx.client_info,
            "method": call.method,
            "tool": call.name,
            "args_redacted": args_redacted,
            "args_sha256": hashlib.sha256(
                json.dumps(call.args, sort_keys=True, ensure_ascii=False).encode()
            ).hexdigest(),
            "decision": action,
            "policy_decision": decision.action,
            "enforced": enforced,
            "rules": decision.rule_ids,
            "reason": decision.reason,
            "by_default": decision.by_default,
            "redactions": dict(decision.findings),
            "approval": approval,
            "engine_error": decision.engine_error,
            "latency_ms": {"proxy": round(proxy_ms, 3)},
            "policy_version": self.policy.digest,
        }
        tag = action.upper() if enforced else f"MONITOR({action})"
        log.info(
            "%s %s %s%s",
            tag,
            call.method,
            call.name,
            f" rules={','.join(decision.rule_ids)}" if decision.rules else "",
        )
        if self.on_decision is not None:
            try:
                self.on_decision(record)
            except Exception:  # logging must never break enforcement
                log.exception("decision sink failed")
