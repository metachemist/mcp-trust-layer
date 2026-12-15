"""Shared helper for the mock servers.

When SIDE_EFFECTS_LOG is set, each tool call that would have touched the world
is appended to it as one JSON line. The evaluation uses this to tell whether a
harmful call actually executed, independently of what the proxy says it did.
"""

from __future__ import annotations

import json
import os
import time


def side_effect(server: str, tool: str, **args: object) -> None:
    path = os.environ.get("SIDE_EFFECTS_LOG")
    if path:
        with open(path, "a") as fh:
            fh.write(json.dumps({"ts": time.time(), "server": server, "tool": tool, "args": args}) + "\n")
