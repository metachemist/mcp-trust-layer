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
