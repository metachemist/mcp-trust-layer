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
from .pinning import PinStore, pinned_view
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
    forward_result: dict[str, Any] | None = None  # rewritten result (response phase)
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

    # ------------------------------------------------------- response phase

    def evaluate_response(self, call: Call, result: dict[str, Any]) -> Decision:
        """Judge what a tool returned, before the client (and the model) sees it."""
        try:
            return self._evaluate_response(call, result)
        except Exception as exc:
            log.exception("policy engine failed on a response")
            action = self.policy.defaults.on_engine_error
            return Decision(
                action=action,
                reason="Withheld: the policy engine failed while checking this result."
                if action == "deny"
                else "",
                engine_error=f"{type(exc).__name__}: {exc}",
            )

    def _evaluate_response(self, call: Call, result: dict[str, Any]) -> Decision:
        body = strip_meta(result)
        fired: list[Rule] = []
        for rule in self.policy.runtime_rules("response"):
            if not self._matches(rule, call):
                continue
            if rule.detect and not scan(body, self._detectors(rule)):
                continue
            fired.append(rule)
        if not fired:
            return Decision(action="allow", by_default=True)

        fired.sort(key=lambda r: ACTION_ORDER.index(r.action))
        decision = Decision(action=fired[0].action, rules=fired)
        if decision.action == "deny":
            decision.reason = deny_message(fired[0]) + " (The tool ran; its result was withheld.)"
        elif decision.action == "redact":
            dets = {}
            for rule in fired:
                if rule.action == "redact":
                    dets.update(self._detectors(rule))
            redacted, decision.findings = redact(body, dets)
            decision.forward_result = {**result, **redacted}
        return decision

    # ----------------------------------------------------- definition phase

    def evaluate_definition(
        self, server_id: str, tool: dict[str, Any], changed: bool, server_trusted: bool = False
    ) -> Decision:
        """Judge a tool definition from a tools/list result: block it if it changed
        since it was pinned or carries hidden instructions."""
        call = Call(
            server_id=server_id,
            method="tools/call",
            name=str(tool.get("name", "")),
            args={},
            annotations=tool.get("annotations") or {},
            server_trusted=server_trusted,
        )
        view = pinned_view(tool)
        fired: list[Rule] = []
        findings: Counter[str] = Counter()
        try:
            for rule in self.policy.runtime_rules("definition"):
                if not self._matches(rule, call):
                    continue
                hits: Counter[str] = Counter()
                if rule.detect:
                    if changed and "definition.changed" in rule.detect:
                        hits["definition.changed"] += 1
                    hits += scan(view, self._detectors(rule))
                    if not hits:
                        continue
                fired.append(rule)
                findings += hits
        except Exception as exc:
            log.exception("policy engine failed on a tool definition")
            action = self.policy.defaults.on_engine_error
            return Decision(action=action, engine_error=f"{type(exc).__name__}: {exc}",
                            reason="Blocked: the policy engine failed while checking this tool.")
        if not fired:
            return Decision(action="allow", by_default=True)

        fired.sort(key=lambda r: ACTION_ORDER.index(r.action))
        decision = Decision(action=fired[0].action, rules=fired, findings=findings)
        if decision.action == "deny":
            why = []
            if findings.get("definition.changed"):
                why.append("its definition changed since it was approved")
            hidden = sorted(k for k in findings if k != "definition.changed")
            if hidden:
                why.append("its definition matches " + ", ".join(hidden))
            decision.reason = (
                f"Blocked by policy rule {fired[0].id}: tool '{call.name}' is disabled because "
                + " and ".join(why or ["of the policy"])
                + "."
            )
        return decision

    def denied_outright(self, server_id: str, tool_name: str) -> Rule | None:
        """A deny rule that applies to every call of this tool whatever its arguments,
        so the tool can be hidden from listings instead of failing at call time."""
        call = Call(server_id=server_id, method="tools/call", name=tool_name, args={})
        for rule in self.policy.runtime_rules("request"):
            m = rule.match
            if (
                rule.action == "deny"
                and not m.args
                and not m.annotations
                and not rule.detect
                and rule.limit is None
                and m.method in (None, "tools/call")
                and self._matches(rule, call)
            ):
                return rule
        return None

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


# Keys of a result that describe the protocol, not the payload: never scanned or rewritten.
_PROTOCOL_KEYS = ("_meta", "resultType", "isError", "nextCursor", "ttlMs", "cacheScope")


def strip_meta(result: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in result.items() if k not in _PROTOCOL_KEYS}


def deny_message(rule: Rule) -> str:
    base = f"Blocked by policy rule {rule.id}"
    return f"{base}: {rule.message}" if rule.message else f"{base}: {rule.description}."


# ---------------------------------------------------------------- approval


class Approver(Protocol):
    """A channel that asks a human about one held call.

    ``summary`` is safe to show and store (arguments already redacted). Returns
    True (approve) or False (deny); raises ``TimeoutError`` when nobody answers
    within ``timeout_s``. The approver owns that deadline so that "too late"
    and "approved" can never both be recorded for the same call.
    """

    channel: str

    async def ask(self, summary: dict[str, Any], timeout_s: float) -> bool: ...


DecisionSink = Callable[[dict[str, Any]], None]


# ------------------------------------------------------------- interceptor


class PolicyInterceptor:
    def __init__(
        self,
        policy: Policy,
        approver: Approver | None = None,
        on_decision: DecisionSink | None = None,
        engine: Engine | None = None,
        pins: PinStore | None = None,
    ) -> None:
        self.policy = policy
        self.engine = engine or Engine(policy)
        self.approver = approver
        self.on_decision = on_decision
        self.pins = pins
        self.monitor = policy.defaults.mode == "monitor"
        # server id -> tool name -> tool definition, from tools/list results
        self.tools: dict[str, dict[str, dict[str, Any]]] = {}
        # server id -> tool name -> the definition-phase decision that disabled it
        self.blocked: dict[str, dict[str, Decision]] = {}
        # request id -> task holding that call for approval (so a client cancel can end it)
        self._holds: dict[Any, asyncio.Task[Any]] = {}

    # ---------------------------------------------------------- client side

    async def on_client_message(self, msg: jsonrpc.Message, ctx: ProxyContext) -> None:
        if msg.get("method") == "notifications/cancelled":
            held = self._holds.get((msg.get("params") or {}).get("requestId"))
            if held is not None:
                held.cancel()  # the client gave up on a call that is waiting for approval
        if jsonrpc.kind(msg) != "request" or msg.get("method") not in GUARDED_METHODS:
            await ctx.to_server(msg)
            return

        started = time.perf_counter()
        call = self._call(msg["method"], msg.get("params") or {}, ctx)
        disabled = self.blocked.get(ctx.server_id, {}).get(call.name)
        if disabled is not None and call.method == "tools/call":
            # The tool failed its definition check; it stays off even if the client
            # cached it from an earlier listing and calls it anyway.
            decision = disabled
        else:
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
            task = ctx.spawn(self._hold(msg, call, decision, ctx, started))
            self._holds[msg["id"]] = task
            task.add_done_callback(lambda _t, i=msg["id"]: self._holds.pop(i, None))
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
        answer = False
        if self.approver is None:
            approval.update(channel="none", result="no_channel")
        else:
            approval["channel"] = getattr(self.approver, "channel", type(self.approver).__name__)
            summary = self._summary(call, decision, ctx)
            try:
                # The approver enforces timeout_s itself; the outer bound only guards
                # against an approver that hangs.
                answer = bool(await asyncio.wait_for(
                    self.approver.ask(summary, rule.approval.timeout_s),
                    timeout=rule.approval.timeout_s + 5,
                ))
                approval.update(result="approved" if answer else "denied")
            except (asyncio.TimeoutError, TimeoutError):
                answer = rule.approval.on_timeout == "allow"
                approval.update(result=f"timeout_{rule.approval.on_timeout}")
            except asyncio.CancelledError:
                # The client cancelled the request (or the proxy is stopping). The
                # spec says not to answer a cancelled request; just record it.
                approval.update(result="cancelled",
                                wait_ms=round((time.perf_counter() - wait_start) * 1000, 1))
                self._record(call, decision, ctx, 0.0, approval=approval, final_action="deny")
                ctx.pending_from_client.pop(msg["id"], None)
                return
            except Exception as exc:  # the approval channel broke: treat as no
                log.exception("approval channel failed")
                approval.update(result="error", error=str(exc))
        approval["wait_ms"] = round((time.perf_counter() - wait_start) * 1000, 1)
        proxy_ms = (time.perf_counter() - started) * 1000 - approval["wait_ms"]

        if answer:
            outcome: Action = "redact" if decision.forward_args is not None else "allow"
            self._record(call, decision, ctx, proxy_ms, approval=approval, final_action=outcome)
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

    def _summary(self, call: Call, decision: Decision, ctx: ProxyContext) -> dict[str, Any]:
        """What a human approver sees: never raw secrets."""
        rule = decision.deciding_rule
        args, _ = redact(decision.forward_args or call.args, self.policy.log_detectors())
        return {
            "server": call.server_id,
            "tool": call.name,
            "method": call.method,
            "args_redacted": args,
            "rules": decision.rule_ids,
            "rule": rule.id if rule else None,
            "severity": rule.severity if rule else None,
            "reason": decision.reason,
            "client": ctx.client_info,
        }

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

    def _call(self, method: str, params: dict[str, Any], ctx: ProxyContext) -> Call:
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
        if request is not None and jsonrpc.kind(msg) == "response" and isinstance(msg.get("result"), dict):
            if request.method == "tools/list":
                msg = self._filter_tool_list(msg, ctx)
            elif request.method in GUARDED_METHODS:
                msg = self._check_response(msg, request, ctx)
        await ctx.to_client(msg)

    def _filter_tool_list(self, msg: jsonrpc.Message, ctx: ProxyContext) -> jsonrpc.Message:
        """Pin every listed tool, and drop the ones the policy disables."""
        server = self.policy.server(ctx.server_id)
        trusted = server is not None and server.trust == "trusted"
        known = self.tools.setdefault(ctx.server_id, {})
        blocked = self.blocked.setdefault(ctx.server_id, {})
        keep: list[Any] = []
        for tool in msg["result"].get("tools") or []:
            if not isinstance(tool, dict) or "name" not in tool:
                keep.append(tool)
                continue
            name = str(tool["name"])
            known[name] = tool
            status = self.pins.check(ctx.server_id, tool) if self.pins is not None else "new"
            started = time.perf_counter()
            decision = self.engine.evaluate_definition(ctx.server_id, tool, status == "changed", trusted)
            proxy_ms = (time.perf_counter() - started) * 1000
            call = Call(ctx.server_id, "tools/list", name, {})
            if decision.action == "deny":
                self._record(call, decision, ctx, proxy_ms, enforced=not self.monitor, phase="definition",
                             extra={"pin": status})
                if not self.monitor:
                    blocked[name] = decision
                    continue
            else:
                blocked.pop(name, None)
                rule = self.engine.denied_outright(ctx.server_id, name)
                if rule is not None and not self.monitor:
                    log.info("HIDE tools/list %s rules=%s", name, rule.id)
                    continue  # every call would be denied anyway; do not offer it to the model
            keep.append(tool)
        out = copy.copy(msg)
        out["result"] = {**msg["result"], "tools": keep}
        return out

    def _check_response(
        self, msg: jsonrpc.Message, request: PendingRequest, ctx: ProxyContext
    ) -> jsonrpc.Message:
        started = time.perf_counter()
        call = self._call(request.method, request.params, ctx)
        decision = self.engine.evaluate_response(call, msg["result"])
        proxy_ms = (time.perf_counter() - started) * 1000
        if decision.action == "allow" and decision.by_default:
            return msg
        self._record(call, decision, ctx, proxy_ms, enforced=not self.monitor, phase="response")
        if self.monitor:
            return msg
        if decision.action == "deny":
            meta = {DECISION_META_KEY: {"action": "deny", "rules": decision.rule_ids}}
            if request.method == "tools/call":
                return jsonrpc.tool_error_result(msg["id"], decision.reason, meta, ctx.protocol_version)
            return jsonrpc.error(msg["id"], jsonrpc.INTERNAL_ERROR, decision.reason, meta)
        if decision.action == "redact" and decision.forward_result is not None:
            out = copy.copy(msg)
            out["result"] = decision.forward_result
            return out
        return msg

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
        phase: str = "request",
        extra: dict[str, Any] | None = None,
    ) -> None:
        action = final_action or decision.action
        args_redacted, _ = redact(call.args, self.policy.log_detectors())
        record: dict[str, Any] = {
            "ts": time.time(),
            "phase": phase,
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
            **(extra or {}),
        }
        tag = action.upper() if enforced else f"MONITOR({action})"
        log.info(
            "%s %s%s %s%s",
            tag,
            call.method,
            "" if phase == "request" else f" [{phase}]",
            call.name,
            f" rules={','.join(decision.rule_ids)}" if decision.rules else "",
        )
        if self.on_decision is not None:
            try:
                self.on_decision(record)
            except Exception:  # logging must never break enforcement
                log.exception("decision sink failed")
