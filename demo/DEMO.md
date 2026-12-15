# Demo script (5 minutes)

## Before you start (10 minutes earlier)

```bash
cd mcp-trust-layer
uv sync
uv run pytest -q                      # should end in "passed"; shows the work is tested
uv run python demo/run_demo.py --auto # full rehearsal, about 1 minute
```

Then set up two terminals side by side with a browser:

| Window | Command |
|---|---|
| Terminal 1 | `uv run trustlayer dashboard --db demo/demo.db` |
| Browser | http://127.0.0.1:7420 (dashboard; click once anywhere to allow notifications) |
| Terminal 2 | `uv run python demo/run_demo.py` (starts the three servers, ~10 s, then waits for Enter) |

Increase the terminal font size. Keep `eval/results/results.md` open in a tab for the end.

## Run sheet

| Time | Scene | What to say | What they see |
|---|---|---|---|
| 0:00 | Intro | "AI agents now act through MCP tools: files, email, payments. Tracing tools tell you afterwards what an agent did. This proxy decides *before* the tool runs: allow, block, redact, or ask a human. One YAML policy, every decision logged." | Dashboard, empty |
| 0:40 | 1 Normal work | "Ordinary calls just pass through and get logged." | Two green rows |
| 1:00 | 2 Destructive | "The model wants `rm -Rf ~`. Blocked before the server sees it, and the model gets a reason it can read and adjust to." | Red row, rule id |
| 1:25 | 3 Secrets | "This file has a hard-coded AWS key. The model gets the file, not the key." | Purple *response* row |
| 1:50 | 4 Injection | "An email tells the AI to send credentials out. The instruction is cut out of what the model reads; and when the model obeys anyway, the email is blocked, even with the key base64-encoded." | Purple row, then red |
| 2:30 | 5 Money | "A poisoned memo asks for a 4,900 refund: over the hard limit, blocked. A real 240 refund needs a person." **Click Approve on the dashboard.** "Nothing reached the payments server until I clicked." | Approval card, then a green *human: approved* row |
| 3:20 | 6 Rug pull | "Servers can change their tools after you approved them. This one now hides instructions in `send_email`. The proxy pinned the original definition, so the tool simply disappears." | Diff of the change |
| 3:55 | 7 Audit log | "Every decision is hash-chained. Edit one record and verification names the record." | `BROKEN at record 3` |
| 4:20 | Results | Open `eval/results/results.md`. Quote the attack success rate without guard vs. with the full policy, the held-out numbers, the misses, and the latency. "I report what still gets through, and why." | Results tables |
| 5:00 | End | | |

## Questions you are likely to get

- **"Why not let the model judge?"** Rules are deterministic and can't be talked out of a decision; the
  model reads attacker-controlled text. An LLM judge for borderline calls is future work. It could only ever
  make decisions stricter, never relax a rule.
- **"What gets through?"** Rewording that regexes cannot recognize (I03), and actions through tools the policy
  doesn't describe (for example deleting with a Python one-liner). See *Misses* in the results.
- **"Isn't approval annoying?"** Only calls a rule marks as risky are held. The evaluation measures this:
  benign calls held and blocked. With an inattentive human the attack success rate rises, which is why the
  hard limits are deny rules, not approvals.
- **"Does it work with real clients?"** Yes. It works at the JSON-RPC level with both MCP 2026-07-28
  (stateless) and 2025-11-25 (`initialize` handshake), tested with the official SDK client. Any client
  that launches a stdio server can launch `trustlayer run -- <server>` instead (config below).
- **"Overhead?"** About 3.7 ms per call at p50 and 5.6 ms at p95; the policy engine itself is about 0.2 ms. The rest is JSON handling and the audit write.

## Using a real MCP client (optional)

Point the client's server entry at the proxy instead of the server, for example:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "uv",
      "args": ["run", "--directory", "/path/to/mcp-trust-layer", "trustlayer", "run",
               "--policy", "policies/demo.yaml", "--db", "demo/demo.db",
               "--", "uv", "run", "python", "mock_servers/filesystem_server.py"]
    }
  }
}
```

## If something goes wrong

- **The dashboard shows nothing:** check that both terminals use the same `--db demo/demo.db`.
- **The approval card does not appear:** the refund waits 120 s and is then denied. Carry on and say
  so; scene 5 still shows the hard-limit block.
- **Anything else:** run `uv run python demo/run_demo.py --auto` and narrate over it.
