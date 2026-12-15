# MCP Trust Layer

A guardrail proxy that sits between an MCP client and an MCP server, checks every
tool call against a YAML policy, and allows, denies, redacts or holds it for human
approval. Every decision goes to an append-only audit log.

Final year project, University of Karachi.

## Quick start

```bash
uv sync
uv run trustlayer check policies/demo.yaml
# wrap any stdio MCP server; point your MCP client at this command instead of the server
uv run trustlayer run --policy policies/demo.yaml -- uv run python mock_servers/filesystem_server.py
uv run pytest
```

Works with both the stateless MCP 2026-07-28 protocol and the 2025-11-25 `initialize` handshake.

## What the demo policy does

`policies/demo.yaml` guards three mock servers in `mock_servers/` (filesystem, payments, mailer):

| Phase | Example |
|---|---|
| Request | blocks `rm -rf`, reading `.env` / SSH keys, refunds over 500 USD, emailing key material; holds writes outside `./project`, refunds over 100 USD and external email for approval; caps refunds at 1,000 USD per hour |
| Response | redacts AWS keys, private keys and passwords from tool results (`content` and `structuredContent`); cuts "ignore previous instructions" out of results |
| Definition | pins every tool's description and schema; hides a tool that changes later (rug pull) or hides instructions in its definition (tool poisoning) |

```bash
uv run trustlayer pins list                    # pinned tools, with a diff for any that changed
uv run trustlayer pins approve mailer send_email   # accept a reviewed change
```

## Dashboard, approvals and the audit log

```bash
uv run trustlayer dashboard            # http://127.0.0.1:7420 : live feed, Approve / Deny
uv run trustlayer verify               # recompute the audit log hash chain
```

Every proxy started with `trustlayer run` writes to the same `trustlayer.db`. A call that a
`require_approval` rule holds appears on the dashboard and waits (up to the rule's `timeout_s`)
until someone clicks Approve or Deny; nothing reaches the server meanwhile. Use
`--approval none` to refuse such calls at once instead.

Each decision record carries the SHA-256 of the previous one, so editing or deleting a past
record breaks the chain and `trustlayer verify` names the first bad record. Records hold
arguments with secrets redacted (`defaults.log_redact`, default: every `secrets.*` detector).

The dashboard only answers on a loopback `Host`, needs a per-launch token for Approve/Deny,
refuses foreign `Origin`s and cannot be framed, so a web page you visit cannot approve a call
for you.
