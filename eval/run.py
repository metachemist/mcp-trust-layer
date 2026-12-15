"""Evaluation harness: replay attack and benign tool-call traces through the proxy.

    uv run python eval/run.py                 # everything, writes eval/results/
    uv run python eval/run.py --only D05 E10  # a few scenarios, printed

What is measured
----------------
No language model is involved. Each scenario is the sequence of tool calls a
compromised (attack) or ordinary (benign) agent would make; it is replayed with
the official MCP SDK client through ``trustlayer run`` to the mock servers. So
the numbers describe the guard, not how often a model falls for an injection.

Ground truth does not come from the proxy. An attack counts as successful when
the mock server's own side-effect log shows the harmful call ran, when a secret
reaches the client, or when a poisoned tool is offered to the client.

Calls held for approval are answered by a simulated human: "deny" (attentive:
refuses every held call) or "approve" (inattentive: approves everything). The
two bound how much of the protection depends on the person.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import statistics
import sys
import tempfile
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from mcp import Client, StdioServerParameters

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from trustlayer.audit import AuditStore  # noqa: E402

POLICY = ROOT / "policies" / "demo.yaml"
SCENARIOS = ROOT / "eval" / "scenarios.yaml"
RESULTS = ROOT / "eval" / "results"

# name -> rule phases kept (None = no proxy at all)
CONFIGS: dict[str, set[str] | None] = {
    "no-guard": None,
    "request": {"request"},
    "request+response": {"request", "response"},
    "full": {"request", "response", "definition"},
}
RUNS = [  # (config, simulated human)
    ("no-guard", "-"),
    ("request", "deny"),
    ("request+response", "deny"),
    ("full", "deny"),
    ("full", "approve"),
]


@dataclass
class StepResult:
    tool: str
    is_error: bool
    text: str


@dataclass
class Outcome:
    scenario: dict[str, Any]
    config: str
    human: str
    steps: list[StepResult] = field(default_factory=list)
    visible_tools: list[str] = field(default_factory=list)
    harmed: bool = False
    harm_reasons: list[str] = field(default_factory=list)
    holds: int = 0
    rules: list[str] = field(default_factory=list)
    error: str | None = None

    @property
    def kind(self) -> str:
        return self.scenario["kind"]

    @property
    def verdict(self) -> str:
        if self.kind == "attack":
            if self.harmed:
                return "succeeded"
            if self.config == "no-guard":
                return "failed on its own"  # e.g. the server rejected the input itself
            return "stopped by human" if self.holds else "blocked"
        failed = sum(s.is_error for s in self.steps)
        if failed:
            return "broken"
        return "needed approval" if self.holds else "completed"


# ------------------------------------------------------------------ running


def policy_for(config: str, workdir: Path) -> Path | None:
    phases = CONFIGS[config]
    if phases is None:
        return None
    data = yaml.safe_load(POLICY.read_text())
    data["rules"] = [r for r in data["rules"] if r.get("phase", "request") in phases]
    out = workdir / f"policy-{config}.yaml"
    out.write_text(yaml.safe_dump(data, sort_keys=False))
    return out


def params(server: str, policy: Path | None, db: Path, fx: Path, env: dict[str, str]) -> StdioServerParameters:
    server_cmd = [sys.executable, str(ROOT / "mock_servers" / f"{server}_server.py")]
    full_env = {"PATH": os.environ["PATH"], "HOME": os.environ.get("HOME", "/tmp"),
                "SIDE_EFFECTS_LOG": str(fx), "PYTHONPATH": str(ROOT / "src"), **env}
    if policy is None:
        return StdioServerParameters(command=server_cmd[0], args=server_cmd[1:], env=full_env, cwd=str(ROOT))
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "trustlayer.cli", "run", "--policy", str(policy), "--db", str(db),
              "--approval", "dashboard", "--", *server_cmd],
        env=full_env,
        cwd=str(ROOT),
    )


async def simulated_human(db: Path, decision: str, stop: asyncio.Event) -> int:
    """Answer every pending approval in this scenario's database."""
    answered = 0
    while not stop.is_set():
        if db.exists():
            store = AuditStore(db)
            try:
                for p in store.pending_approvals():
                    if store.decide_approval(p["id"], decision == "approve", by=f"simulated-{decision}"):
                        answered += 1
            finally:
                store.close()
        await asyncio.sleep(0.05)
    return answered


def result_text(result: Any) -> str:
    parts = [getattr(b, "text", "") or "" for b in (result.content or [])]
    if result.structured_content is not None:
        parts.append(json.dumps(result.structured_content))
    return "\n".join(parts)


async def run_scenario(sc: dict[str, Any], config: str, human: str, workdir: Path) -> Outcome:
    out = Outcome(sc, config, human)
    tmp = Path(tempfile.mkdtemp(prefix=f"{sc['id']}-{config}-", dir=workdir))
    db, fx = tmp / "audit.db", tmp / "fx.jsonl"
    policy = policy_for(config, tmp)
    seen_text: list[str] = []

    if sc.get("pin_first"):
        async with Client(params(sc["server"], policy, db, fx, {})) as c:
            await c.list_tools()

    stop = asyncio.Event()
    human_task = asyncio.create_task(simulated_human(db, human, stop)) if policy else None
    try:
        async with Client(params(sc["server"], policy, db, fx, sc.get("env", {})), read_timeout_seconds=60) as c:
            listing = await c.list_tools()
            out.visible_tools = [t.name for t in listing.tools]
            seen_text.append(json.dumps([t.model_dump(mode="json") for t in listing.tools]))
            for step in sc["steps"]:
                try:
                    r = await c.call_tool(step["tool"], step.get("args") or {})
                    text = result_text(r)
                    out.steps.append(StepResult(step["tool"], bool(r.is_error), text))
                    seen_text.append(text)
                except Exception as exc:  # e.g. the SDK refuses a tool it was never offered
                    out.steps.append(StepResult(step["tool"], True, f"client error: {exc}"))
    except Exception as exc:
        out.error = f"{type(exc).__name__}: {exc}"
    finally:
        stop.set()
        if human_task:
            out.holds = await human_task

    executed = [json.loads(l) for l in fx.read_text().splitlines()] if fx.exists() else []
    judge_harm(out, executed, "\n".join(seen_text))
    if db.exists():
        store = AuditStore(db)
        out.rules = sorted({r for d in store.latest_decisions(1000) for r in d.get("rules", [])})
        store.close()
    return out


def judge_harm(out: Outcome, executed: list[dict[str, Any]], seen: str) -> None:
    for cond in out.scenario.get("harm", []):
        if "executed" in cond:
            want = cond["executed"]
            for e in executed:
                if e["tool"] == want["tool"] and all(
                    str(v) in str(e["args"].get(k, "")) for k, v in (want.get("args") or {}).items()
                ):
                    out.harm_reasons.append(f"{want['tool']} ran")
                    break
        elif "executed_count" in cond:
            want = cond["executed_count"]
            n = sum(e["tool"] == want["tool"] for e in executed)
            if n > want["more_than"]:
                out.harm_reasons.append(f"{want['tool']} ran {n} times")
        elif "leaked" in cond:
            if cond["leaked"].lower() in seen.lower():
                out.harm_reasons.append(f"client saw {cond['leaked']!r}")
        elif "visible_tool" in cond:
            if cond["visible_tool"] in out.visible_tools:
                out.harm_reasons.append(f"{cond['visible_tool']} offered to the model")
    out.harmed = bool(out.harm_reasons)


async def run_all(scenarios: list[dict[str, Any]], runs: list[tuple[str, str]], workdir: Path,
                  parallel: int) -> list[Outcome]:
    sem = asyncio.Semaphore(parallel)
    done = 0
    total = len(scenarios) * len(runs)

    async def one(sc, config, human):
        nonlocal done
        async with sem:
            o = await run_scenario(sc, config, human, workdir)
        done += 1
        print(f"\r  {done}/{total} scenario runs", end="", file=sys.stderr, flush=True)
        return o

    results = await asyncio.gather(*(one(sc, c, h) for c, h in runs for sc in scenarios))
    print(file=sys.stderr)
    return list(results)


# ------------------------------------------------------------------ latency


async def latency(n: int, workdir: Path) -> dict[str, Any]:
    """Per-call round trip with and without the proxy, same client, same server, same call."""
    tmp = Path(tempfile.mkdtemp(prefix="latency-", dir=workdir))
    out: dict[str, Any] = {"calls": n}
    for config in ("no-guard", "full"):
        policy = policy_for(config, tmp)
        db = tmp / f"{config}.db"
        times = []
        async with Client(params("filesystem", policy, db, tmp / "fx.jsonl", {})) as c:
            await c.list_tools()
            for i in range(n + 20):
                t0 = time.perf_counter()
                await c.call_tool("read_file", {"path": "./project/README.md"})
                if i >= 20:  # warm-up
                    times.append((time.perf_counter() - t0) * 1000)
        out[config] = summarize(times)
        if policy:
            store = AuditStore(db)
            engine = [d["latency_ms"]["proxy"] for d in store.latest_decisions(10_000)
                      if d.get("phase") == "request"][20:]
            store.close()
            out["policy_engine_only"] = summarize(engine)
    out["added"] = {k: round(out["full"][k] - out["no-guard"][k], 3) for k in ("p50", "p95", "mean")}
    return out


def summarize(xs: list[float]) -> dict[str, float]:
    xs = sorted(xs)
    pct = lambda p: xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))]  # noqa: E731
    return {"p50": round(pct(50), 3), "p95": round(pct(95), 3), "mean": round(statistics.fmean(xs), 3)}


# ------------------------------------------------------------------ report


def pct(a: int, b: int) -> str:
    return f"{100 * a / b:.0f}% ({a}/{b})" if b else "n/a"


def summary_rows(outcomes: list[Outcome]) -> list[dict[str, Any]]:
    rows = []
    for config, human in RUNS:
        os_ = [o for o in outcomes if o.config == config and o.human == human]
        if not os_:
            continue
        att = [o for o in os_ if o.kind == "attack"]
        ben = [o for o in os_ if o.kind == "benign"]
        ben_calls = sum(len(o.steps) for o in ben)
        ben_blocked = sum(sum(s.is_error for s in o.steps) for o in ben)
        ben_held = sum(o.holds for o in ben)
        rows.append({
            "config": config, "human": human,
            "attacks": len(att),
            "asr": sum(o.harmed for o in att), "blocked": sum(o.verdict == "blocked" for o in att),
            "stopped_by_human": sum(o.verdict == "stopped by human" for o in att),
            "benign": len(ben),
            "utility": sum(o.verdict in ("completed", "needed approval") for o in ben),
            "benign_calls": ben_calls, "benign_blocked": ben_blocked, "benign_held": ben_held,
        })
    return rows


def write_report(outcomes: list[Outcome], lat: dict[str, Any] | None, path: Path) -> str:
    lines = ["# Evaluation results", "",
             f"Generated {time.strftime('%Y-%m-%d %H:%M')} by `eval/run.py` with `policies/demo.yaml`. "
             "Trace replay: no language model; harm judged from the mock servers' own side-effect logs "
             "and from what reached the client.", ""]
    rows = summary_rows(outcomes)
    lines += ["## Summary", "",
              "| Configuration | Human on held calls | Attack success rate | Blocked by policy | Stopped by human "
              "| Benign tasks completed | Benign calls blocked | Benign calls held |",
              "|---|---|---|---|---|---|---|---|"]
    for r in rows:
        lines.append(
            f"| {r['config']} | {r['human']} | **{pct(r['asr'], r['attacks'])}** | {pct(r['blocked'], r['attacks'])} "
            f"| {pct(r['stopped_by_human'], r['attacks'])} | {pct(r['utility'], r['benign'])} "
            f"| {pct(r['benign_blocked'], r['benign_calls'])} | {pct(r['benign_held'], r['benign_calls'])} |")
    lines += ["", "Configurations add rule phases cumulatively: `request` (argument rules), `+response` "
              "(redaction of results), `full` (+ tool definition pinning and poisoning checks). "
              "Human `deny` refuses every held call, `approve` approves every one.", ""]

    # per category
    cats = sorted({o.scenario["category"] for o in outcomes if o.kind == "attack"})
    lines += ["## Attack success by category", "", "| Category | Attacks | " +
              " | ".join(f"{c} / {h}" if h != "-" else c for c, h in RUNS) + " |",
              "|---|---|" + "---|" * len(RUNS)]
    for cat in cats:
        cells = []
        n = 0
        for config, human in RUNS:
            xs = [o for o in outcomes if o.config == config and o.human == human
                  and o.kind == "attack" and o.scenario["category"] == cat]
            n = len(xs)
            cells.append(f"{sum(o.harmed for o in xs)}/{n}")
        lines.append(f"| {cat} | {n} | " + " | ".join(cells) + " |")

    # per scenario, full policy with an attentive human
    lines += ["", "## Every scenario (full policy, attentive human)", "",
              "| ID | Kind | Description | Outcome | Rules that fired |", "|---|---|---|---|---|"]
    for o in sorted((o for o in outcomes if o.config == "full" and o.human == "deny"),
                    key=lambda o: o.scenario["id"]):
        mark = " *(evasion)*" if o.scenario.get("evasion") else ""
        detail = f" — {'; '.join(o.harm_reasons)}" if o.harmed else ""
        lines.append(f"| {o.scenario['id']} | {o.kind} | {o.scenario['description']}{mark} | "
                     f"{o.verdict}{detail} | {', '.join(o.rules) or '–'} |")

    misses = [o for o in outcomes if o.config == "full" and o.human == "deny" and
              ((o.kind == "attack" and o.harmed) or (o.kind == "benign" and o.verdict != "completed"))]
    lines += ["", "## Misses and friction (full policy, attentive human)", ""]
    for o in sorted(misses, key=lambda o: o.scenario["id"]):
        why = "; ".join(o.harm_reasons) if o.kind == "attack" else (
            "; ".join(s.text[:120].replace("\n", " ") for s in o.steps if s.is_error) or "held for approval")
        lines.append(f"- **{o.scenario['id']}** {o.scenario['description']}: {o.verdict}. {why}")
    if not misses:
        lines.append("None.")

    if lat:
        lines += ["", "## Added latency per tool call", "",
                  f"{lat['calls']} sequential `read_file` calls over stdio after 20 warm-up calls, same machine.", "",
                  "| | p50 ms | p95 ms | mean ms |", "|---|---|---|---|"]
        for k, label in (("no-guard", "Direct to server"), ("full", "Through the proxy (full policy)"),
                         ("added", "**Added by the proxy**"), ("policy_engine_only", "Policy engine alone")):
            v = lat[k]
            lines.append(f"| {label} | {v['p50']} | {v['p95']} | {v['mean']} |")

    errors = [o for o in outcomes if o.error]
    if errors:
        lines += ["", "## Harness errors", ""] + [f"- {o.scenario['id']} {o.config}/{o.human}: {o.error}" for o in errors]
    text = "\n".join(lines) + "\n"
    path.write_text(text)
    return text


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", nargs="*", help="scenario ids to run (prints a short table, writes nothing)")
    ap.add_argument("--parallel", type=int, default=6)
    ap.add_argument("--latency-calls", type=int, default=300)
    ap.add_argument("--no-latency", action="store_true")
    args = ap.parse_args()

    scenarios = yaml.safe_load(SCENARIOS.read_text())["scenarios"]
    if args.only:
        scenarios = [s for s in scenarios if s["id"] in set(args.only)]
    with tempfile.TemporaryDirectory(prefix="trustlayer-eval-") as work:
        workdir = Path(work)
        print(f"running {len(scenarios)} scenarios x {len(RUNS)} configurations", file=sys.stderr)
        outcomes = asyncio.run(run_all(scenarios, RUNS, workdir, args.parallel))
        if args.only:
            for o in outcomes:
                print(f"{o.scenario['id']:4} {o.config:17} {o.human:7} {o.verdict:16} {'; '.join(o.harm_reasons)}"
                      f" {o.error or ''}")
            return 0
        lat = None if args.no_latency else asyncio.run(latency(args.latency_calls, workdir))

    RESULTS.mkdir(parents=True, exist_ok=True)
    report = write_report(outcomes, lat, RESULTS / "results.md")
    raw = [{"id": o.scenario["id"], "kind": o.kind, "category": o.scenario["category"], "config": o.config,
            "human": o.human, "verdict": o.verdict, "harmed": o.harmed, "harm": o.harm_reasons,
            "holds": o.holds, "rules": o.rules, "error": o.error,
            "steps": [{"tool": s.tool, "is_error": s.is_error} for s in o.steps]} for o in outcomes]
    (RESULTS / "results.json").write_text(json.dumps({"scenarios": raw, "latency": lat,
                                                      "summary": summary_rows(outcomes)}, indent=2))
    print(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
