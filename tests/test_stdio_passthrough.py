"""End to end: the official SDK client talks to a mock server through `trustlayer run`."""

import asyncio
import json
import sqlite3
import sys

import pytest
from mcp import Client, StdioServerParameters


def _params(db):
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "trustlayer.cli", "run", "--db", str(db), "--log-messages", "--",
              sys.executable, "mock_servers/filesystem_server.py"],
    )


@pytest.mark.parametrize("mode", ["auto", "legacy"])  # 2026-07-28 stateless, 2025-11-25 handshake
async def test_passthrough(tmp_path, mode):
    db = tmp_path / "audit.db"
    async with Client(_params(db), mode=mode) as client:
        tools = await client.list_tools()
        assert "read_file" in {t.name for t in tools.tools}
        ok = await client.call_tool("read_file", {"path": "./project/README.md"})
        assert not ok.is_error and "Demo project" in ok.content[0].text
        missing = await client.call_tool("read_file", {"path": "/nope"})
        assert missing.is_error and "no such file" in missing.content[0].text

    rows = sqlite3.connect(db).execute("SELECT direction, kind, method FROM messages ORDER BY seq").fetchall()
    calls = [r for r in rows if r[2] == "tools/call"]
    assert len(calls) == 2
    # every client request got exactly one paired response
    assert sum(1 for r in rows if r[0] == "c2s" and r[1] == "request") == sum(
        1 for r in rows if r[0] == "s2c" and r[1] in ("response", "error"))


async def test_parse_error_for_garbage(tmp_path):
    proc = await asyncio.create_subprocess_exec(
        sys.executable, "-m", "trustlayer.cli", "run",
        "--db", str(tmp_path / "a.db"), "--", sys.executable, "mock_servers/filesystem_server.py",
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE)
    proc.stdin.write(b"this is not json\n")
    await proc.stdin.drain()
    line = await asyncio.wait_for(proc.stdout.readline(), 10)
    assert json.loads(line)["error"]["code"] == -32700
    proc.stdin.close()
    await asyncio.wait_for(proc.wait(), 10)
