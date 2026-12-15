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
