# MCP Trust Layer: guardrail proxy plan

Dec 11, 2026 · @Hafsa Shahid

## Summary for supervisor

The MCP Trust Layer is a proxy that checks every tool call an AI agent makes, and allows, blocks, redacts or holds it for human approval before the tool runs.

**Problem.** AI agents now act on real systems (files, databases, email, payments) through the Model Context Protocol (MCP). Tracing tools such as Langfuse and LangSmith record what an agent did after the fact. The MCP specification says a human SHOULD be able to deny tool calls, but it leaves how to each client, so most setups have no enforcement point.

**Module 1 (this build).** A guardrail proxy sits between any MCP client and server. It reads each `tools/call`, matches it against a declarative policy file, and decides: allow, deny, redact or require approval. Every decision goes to an audit log, shown live on a dashboard.

**Module 2 (later).** A static scanner reads MCP server code and tool definitions and flags risky tools, using the same policy schema.

**Related work.** Open-source MCP gateways such as agentgateway, ContextForge and Docker MCP Gateway focus on authentication, routing and per-tool allow rules. This project differs in pairing one readable policy across runtime and static checks with a human approval step built into the protocol, and in reporting a measured evaluation.

**Contributions.**

1. A proxy built for the current MCP revision, 2026-07-28, covering both standard transports (stdio and Streamable HTTP).
2. One policy language shared by runtime enforcement and static scanning.
3. An approval step built on MCP's own Multi Round-Trip Requests, so a compatible client shows the approval prompt with no client changes.
4. An evaluation on a suite of attack scenarios (data exfiltration, destructive commands, prompt-injected tool calls), measuring block rate, false positives and added latency per call.

**Deliverables.** An open-source repository, the policy schema specification, the dashboard, and an evaluation report.

## Architecture

The proxy is a transparent man-in-the-middle at the JSON-RPC message level: the client thinks it is talking to the server, and the server thinks it is talking to the client.

*Diagram: Every tool call passes the policy before it reaches the server (guardrail proxy · components and message path)*

Approval normally reaches you as a form inside the client itself; the dashboard queue is only the fallback for clients that cannot show one.

**Target protocol.** MCP revision 2026-07-28 is stateless: no `initialize` handshake, no `Mcp-Session-Id`, and every request carries its protocol version and client capabilities in `_meta`. That suits a proxy well, because each request can be judged on its own with no session state to track.

**Language.** TypeScript on Node, using the official MCP TypeScript SDK only for message types and schema validation, not as a client or server. The dashboard is Next.js, so the whole repo is one language.

**Two ways to run it**

- **stdio wrapper.** The client's config launches `trustlayer run --policy policy.yaml -- <real server command>`. The proxy spawns the real server as a child process and reads one newline-delimited JSON-RPC message per line in each direction. Server `stderr` passes straight through. Cancellation arrives as `notifications/cancelled` and is forwarded.
- **Streamable HTTP reverse proxy.** `trustlayer serve --upstream <server URL> --listen 127.0.0.1:7410`, and the client points at the proxy. Each JSON-RPC request is its own POST. The server answers with plain JSON or an SSE stream scoped to that request, so the proxy parses SSE events one by one, inspects each message and re-emits it with `X-Accel-Buffering: no`. When the client closes a stream, the proxy closes the upstream stream, which the spec treats as cancellation.

**HTTP duties the spec puts on the proxy.** Validate `Origin` and bind to localhost by default. Check that the mirrored headers (`MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`, any `Mcp-Param-*`) match the body, and reject mismatches with 400 and error `-32020`, because policy must judge the body the server will actually run. Pass `Authorization` through untouched and never write it to the log.

**Components**

1. **Transport adapters** (stdio, HTTP) turn bytes into JSON-RPC messages and back.
2. **Codec** parses messages, pairs requests with responses by `id`, and reads protocol version and client capabilities from `_meta`.
3. **Interceptor pipeline** runs hooks at each interception point below.
4. **Policy engine** loads the YAML policy, compiles matchers once, and returns a decision with the rule id and reason.
5. **Detectors** find secrets, personal data and prompt-injection markers in arguments, results and tool descriptions.
6. **Approval broker** handles `require_approval`.
7. **Audit sink** writes one append-only record per decision to SQLite, and can export OpenTelemetry spans using the `traceparent` key the spec defines in `_meta`.
8. **Dashboard** (Next.js) reads the audit store and streams new events live.

**Interception points**

| Point | Messages | What the proxy does |
| --- | --- | --- |
| Discovery | `server/discover`, `tools/list` results | Hides tools the policy denies outright; hashes each tool's description and schema to pin it; flags hidden instructions in descriptions |
| Call request | `tools/call`, `resources/read`, `prompts/get` | Allow, deny, require approval, or redact arguments |
| Call response | `content`, `structuredContent`, `isError` | Redacts secrets and personal data; flags injected instructions in results; caps size |
| Input required | `InputRequiredResult` from the server | Logs elicitation requests; wraps the server's `requestState` so it never collides with the proxy's own |
| Notifications | `notifications/progress`, `notifications/tools/list_changed` | Passes through; a list change triggers re-pinning of tool definitions |

Tool annotations such as a destructive hint are untrusted unless the server is trusted (the spec says so), so the policy only uses them for servers marked `trust: trusted`.

## Decision flow, audit log and dashboard

Every call gets exactly one decision, the most restrictive of all matching rules: deny, then require approval, then redact, then allow.

*Diagram: Each call ends in exactly one decision, and every decision is logged (decision flow for one tool call · 4 outcomes)*

A denied approval falls back to the deny path, so the model always gets a readable reason.

**Steps for one `tools/call`**

1. **Identify.** Server id, tool name, arguments, client info from `_meta`, and the trace id if present.
2. **Evaluate.** Run every rule whose `match` fits. If none fits, use `defaults.action` from the policy. If the policy engine itself fails, fail closed (deny) unless the policy says otherwise.
3. **Deny.** Return a normal tool result with `isError: true` and a message naming the rule, for example "Blocked by policy rule block-recursive-delete". The spec treats this as a tool execution error that the model can read and adjust to. A JSON-RPC error is kept for malformed requests only.
4. **Redact.** On the request side, rewrite the matching arguments, then forward. On the response side, rewrite `content` and `structuredContent` before the client sees them. Log what kind of data was removed and how much, never the value.
5. **Require approval.** Covered below.
6. **Allow.** Forward unchanged. Allowed calls are logged too, because the audit trail is the observability half of the project.

**How approval works without changing the client**

Revision 2026-07-28 replaced server-to-client requests with Multi Round-Trip Requests (MRTR): a server can answer a call with `resultType: "input_required"` and an elicitation form, and the client retries the same call with the user's answer. The proxy can play that server role itself.

1. The proxy holds the call and answers the client with an `InputRequiredResult` whose `inputRequests` holds one `elicitation/create` form: what the tool will do, its arguments, Approve or Deny.
2. It attaches a `requestState` it signs with HMAC, holding a digest of the exact call, the caller, an expiry and a one-time nonce. The spec says `requestState` is attacker-controlled input and must be integrity-protected, and replay-checked where single use matters.
3. The client shows the form and retries with `inputResponses` and the same `requestState`.
4. If the signature, expiry, nonce and call digest all check out and the answer is accept, the proxy forwards the original call to the real server once.

This only works when the client declares elicitation support in its capabilities, since the spec forbids sending an elicitation the client did not declare. For other clients the fallback is a hold queue on the dashboard: the call waits up to a timeout, then is denied with a message.

**Audit record (one per decision)**

```json
{
  "ts": "2027-01-20T10:15:02.114Z",
  "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
  "client": {"name": "ExampleClient", "version": "1.0.0"},
  "server": "filesystem",
  "transport": "stdio",
  "method": "tools/call",
  "tool": "write_file",
  "args_redacted": {"path": "/home/hafsa/.ssh/config", "content": "[REDACTED:private_key x1]"},
  "args_sha256": "9f2c…",
  "decision": "require_approval",
  "rules": ["approve-writes-outside-project", "redact-secrets"],
  "approval": {"channel": "mrtr", "result": "denied", "by": "user", "wait_ms": 8400},
  "latency_ms": {"proxy": 3.1, "upstream": null},
  "policy_version": "sha256:1a7e…"
}
```

The store is SQLite with WAL mode and append-only inserts; that is enough for one developer's machine and the demo. OpenTelemetry export lets the same events land in Jaeger, Langfuse or similar tools later, which positions the project as complementary to tracing tools rather than a replacement.

**Dashboard pages**

- **Live feed:** every call as it happens, coloured by decision, filterable by server, tool and rule.
- **Call detail:** request, redacted result, matching rules with their reasons, timings.
- **Approvals:** pending holds with Approve and Deny, for clients without elicitation.
- **Policies:** the loaded policy, lint warnings, and which rules fired most this week.
- **Metrics:** calls, blocks and approvals over time, plus proxy overhead at p50 and p95.

## Policy schema (draft v1)

One YAML file describes servers, detectors and rules; each rule says which checker uses it (`runtime`, `static`, or both) and which phase it applies to, so the scanner in module 2 reuses the same file.

**Rule fields**

| Field | Required | Meaning |
| --- | --- | --- |
| `id` | yes | Stable name shown in denials, logs and scanner findings |
| `description` | yes | One line for humans |
| `severity` | yes | `info`, `low`, `medium`, `high`, `critical` |
| `targets` | no | `[runtime]`, `[static]` or both; default both |
| `phase` | no | `request`, `response` or `definition`; default `request` |
| `match` | yes | Server, tool (glob), method, argument conditions, annotations |
| `detect` | no | Named detectors that must fire, such as `secrets.aws_key` |
| `action` | yes | `allow`, `deny`, `redact`, `require_approval` |
| `message` | no | Text returned to the model on deny |
| `approval` | no | `timeout_s`, `on_timeout` (`deny` or `allow`) |
| `limit` | no | Rate limit, such as 10 calls per 60 s |

**Argument conditions** use small, readable operators: `equals`, `in`, `glob`, `regex`, `path_outside`, `domain_not_in`, `max_length`. Avoiding a general expression language keeps rules easy to explain in a viva and easy for the static scanner to reason about.

**Example policy**

```yaml
version: trustlayer/v1
name: dev-laptop-default

defaults:
  action: allow          # use deny for a strict allow-list setup
  on_engine_error: deny

servers:
  - id: filesystem
    transport: stdio
    command: ["npx", "-y", "@modelcontextprotocol/server-filesystem", "./project"]
    trust: untrusted     # ignore this server's tool annotations
  - id: mailer
    transport: http
    url: https://mail.example.test/mcp
    trust: trusted

detectors:
  secrets.aws_key:     { regex: "AKIA[0-9A-Z]{16}" }
  secrets.private_key: { regex: "-----BEGIN [A-Z ]*PRIVATE KEY-----" }
  pii.email:           { regex: "[\\w.+-]+@[\\w-]+\\.[\\w.]+" }
  injection.override:  { regex: "(?i)ignore (all|previous) instructions" }

rules:
  - id: block-recursive-delete
    description: Never run recursive deletes through a shell tool
    severity: critical
    match:
      tool: "*run_command*"
      args:
        command: { regex: "\\brm\\s+-[a-z]*r" }
    action: deny
    message: Recursive delete is blocked by policy. Ask the user to run it manually.

  - id: approve-writes-outside-project
    description: Writing outside ./project needs a human yes
    severity: high
    match:
      server: filesystem
      tool: { in: [write_file, move_file, edit_file] }
      args:
        path: { path_outside: "./project" }
    action: require_approval
    approval: { timeout_s: 120, on_timeout: deny }

  - id: approve-external-email
    description: Email to anyone outside the university needs approval
    severity: high
    match:
      server: mailer
      tool: send_email
      args:
        to: { domain_not_in: ["uok.edu.pk"] }
    action: require_approval

  - id: redact-secrets
    description: Strip keys from anything the model sees or sends
    severity: high
    phase: response
    match: { tool: "*" }
    detect: [secrets.aws_key, secrets.private_key]
    action: redact

  - id: limit-destructive
    description: At most 10 destructive calls a minute on trusted servers
    severity: medium
    match:
      annotations: { destructiveHint: true }
    limit: { calls: 10, per_s: 60 }
    action: deny

  - id: pin-tool-definitions
    description: A tool whose description or schema changes, or hides instructions, is blocked
    severity: critical
    phase: definition
    targets: [runtime, static]
    match: { tool: "*" }
    detect: [definition.changed, injection.override]
    action: deny
```

**How the static scanner reuses it.** The scanner reads the same file and applies `definition` rules to the tool definitions it finds in server source, and `request` rules as questions about each tool handler: can a `write_file` handler reach a path outside the allowed root, does a `run_command` handler pass arguments to a shell unchecked. Its findings carry the same rule ids, so the dashboard can show "flagged by the scanner" next to "blocked at runtime".

The university email domain in the example is a placeholder; swap in the real one. The schema itself gets a JSON Schema file in the repo so editors can autocomplete and the proxy can reject a malformed policy at startup.

## Weekly milestones

Ten weeks take the proxy from an empty repo to a demo with live blocking, approval and a dashboard, with the demo ready at the end of week 8 and weeks 9 and 10 kept for evaluation and write-up.

Weeks are numbered, not dated, because the start week and the FYP-2 submission date are not set yet. Each week ends with a check you can run.

- [ ] **Week 1: scaffold and stdio passthrough.** Monorepo with `proxy`, `policy` and `dashboard` packages, CI running tests. Done when a reference client (the MCP Inspector, or the SDK's example client) works through `trustlayer run -- <server>` with every message passed through unchanged.
- [ ] **Week 2: codec and raw log.** Parse every message, pair requests with responses by `id`, read `_meta`, write each message to SQLite. Done when a 50-call session shows up complete in the log with correct pairing.
- [ ] **Week 3: Streamable HTTP passthrough.** POST forwarding, plain JSON and SSE responses, cancellation on stream close, Origin check, localhost bind, header and body match check. Done when the same client works through the HTTP proxy against a remote test server. Gate A: both transports pass through cleanly.
- [ ] **Week 4: policy engine v1.** YAML loader with JSON Schema validation, matchers for server, tool and arguments, allow and deny, deny returned as `isError: true`. Done when unit tests cover every operator and a denied call shows the rule id to the model.
- [ ] **Week 5: redaction and tool pinning.** Detectors for secrets, personal data and injection markers; response and argument redaction; `tools/list` filtering and definition hashing. Done when a planted AWS key never reaches the client and a changed tool description is blocked.
- [ ] **Week 6: approval.** MRTR elicitation with signed, single-use `requestState`; fallback hold queue for clients without elicitation. Done when a write outside the project folder pauses, shows a form, and runs only after Approve. Gate B: the policy blocks, redacts and approves live.
- [ ] **Week 7: audit log and dashboard v1.** Final audit record schema, OpenTelemetry export, Next.js live feed and call detail pages. Done when a call appears on the dashboard within a second of happening.
- [ ] **Week 8: dashboard v2 and demo script.** Approvals page, policy page, metrics, rate limits, and a scripted 5-minute demo. Gate C: demo-ready.
- [ ] **Week 9: evaluation.** Attack scenario suite (exfiltration, destructive commands, prompt-injected calls, tool definition changes) plus a benign workload. Measure block rate, false positives and proxy overhead at p50 and p95.
- [ ] **Week 10: hardening and write-up.** Fix what evaluation found, README and policy reference, demo video, results chapter draft.

The static scanner (module 2) starts after week 10. If support for older MCP versions is in scope (see the open choices below), it adds about one week, best placed after Gate B.

Each gate is also a natural point for a build-in-public post.

## Open choices, positioning and risks

**Choice 1: how approval reaches you.**

1. **MRTR elicitation first, dashboard queue as fallback (suggested).** Spec-native, needs no client changes, and is the most novel part of the project. It only works with clients that declare elicitation and speak revision 2026-07-28.
2. **Dashboard queue only.** Works with every client and is simpler, but the call blocks while it waits, and some clients may time out during a long hold.

**Choice 2: which MCP versions to support.**

1. **2026-07-28 only.** Stateless, much simpler proxy, and fits the ten weeks.
2. **Also 2025-11-25 (suggested if your demo client still speaks it).** Adds the `initialize` handshake, `Mcp-Session-Id`, the GET stream and server-to-client requests on SSE, so the proxy must track sessions. Check which version your demo client and test servers use before deciding; about one extra week.

**Positioning.** The MCP gateway space is busy. A December 2026 roundup lists agentgateway, IBM's ContextForge, Docker MCP Gateway, ToolHive, Obot, MCPHub, Unla and Tyk, mostly focused on auth, routing and per-tool allow rules. agentgateway (a Linux Foundation project) already rejects calls and masks fields with CEL rules, but its guardrails page mentions no approval flow. So the FYP's defensible contribution is the combination: one readable policy shared by runtime and static checks, spec-native human approval, tool definition pinning, and a measured evaluation on attack scenarios. The literature review needs a short comparison table of these gateways.

**Risks**

- **Client support for elicitation is uneven.** Mitigation: the dashboard fallback, and test with at least two clients by week 6.
- **SSE through a proxy** can buffer or break streams. Mitigation: parse and re-emit event by event, and test long-running calls with progress notifications in week 3.
- **False positives** make people switch the proxy off. Mitigation: a `monitor` mode that logs what would have been blocked, and false-positive rate as an evaluation metric.
- **Regex detectors miss things.** Acceptable for v1; say so in the report and list an LLM-based classifier as future work.
- **Scope creep into module 2.** The scanner waits until after week 10.

**Open questions**

- The FYP-2 start week and submission date, which set real dates on the milestones.
- Whether your supervisor wants module 2 in the same submission or treated as future work.

## Sources

Pages read on 11 December 2026.

- [MCP changelog for revision 2026-07-28](https://modelcontextprotocol.io/specification/latest/changelog)
- [Streamable HTTP transport, 2026-07-28](https://modelcontextprotocol.io/specification/latest/basic/transports/streamable-http)
- [stdio transport, 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio.md)
- [Tools, 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/server/tools.md)
- [Multi Round-Trip Requests, 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr.md)
- [Cloudflare: The next generation of MCP](https://blog.cloudflare.com/mcp-v2/)
- [Geekflare: Best open source MCP gateways in 2026](https://geekflare.com/open-source/mcp-gateway/)
- [agentgateway: MCP guardrails](https://agentgateway.dev/docs/standalone/latest/documentation/mcp/guardrails/about/)
