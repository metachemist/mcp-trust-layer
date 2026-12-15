"""Command line: ``trustlayer run --policy policy.yaml -- <server command>``."""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys

from .audit import AuditStore
from .interceptor import Interceptor, Passthrough


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="trustlayer", description="MCP Trust Layer guardrail proxy")
    sub = p.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="wrap a stdio MCP server: trustlayer run [opts] -- <cmd> ...")
    run.add_argument("--policy", help="policy YAML file (omit for plain passthrough)")
    run.add_argument("--server-id", default=None, help="server id in the policy (default: from policy)")
    run.add_argument(
        "--db",
        default=os.environ.get("TRUSTLAYER_DB", "trustlayer.db"),
        help="SQLite audit store (default: ./trustlayer.db or $TRUSTLAYER_DB)",
    )
    run.add_argument(
        "--log-messages",
        action="store_true",
        help="also record every raw message (debug only: raw messages may contain secrets)",
    )
    run.add_argument(
        "--approval",
        choices=["dashboard", "none"],
        default="dashboard",
        help="where require_approval calls wait: the dashboard (default) or nowhere (deny at once)",
    )
    run.add_argument("-v", "--verbose", action="store_true", help="debug logging on stderr")
    run.add_argument("server_command", nargs=argparse.REMAINDER, help="-- <server command>")

    check = sub.add_parser("check", help="validate a policy file and print a summary")
    check.add_argument("policy")

    dash = sub.add_parser("dashboard", help="live feed and approvals in the browser")
    dash.add_argument("--db", default=os.environ.get("TRUSTLAYER_DB", "trustlayer.db"))
    dash.add_argument("--port", type=int, default=7420)
    dash.add_argument("--host", default="127.0.0.1", help="bind address (keep it on loopback)")

    verify = sub.add_parser("verify", help="check the audit log hash chain")
    verify.add_argument("--db", default=os.environ.get("TRUSTLAYER_DB", "trustlayer.db"))

    pins = sub.add_parser("pins", help="list, approve or reset pinned tool definitions")
    pins.add_argument("--db", default=os.environ.get("TRUSTLAYER_DB", "trustlayer.db"))
    pins_sub = pins.add_subparsers(dest="pins_command", required=True)
    pins_sub.add_parser("list", help="show pinned tools and pending changes")
    approve = pins_sub.add_parser("approve", help="accept a changed tool definition")
    approve.add_argument("server")
    approve.add_argument("tool")
    reset = pins_sub.add_parser("reset", help="forget pins (all, or one server's)")
    reset.add_argument("server", nargs="?")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    logging.basicConfig(
        stream=sys.stderr,  # stdout belongs to the JSON-RPC stream
        level=logging.DEBUG if getattr(args, "verbose", False) else logging.INFO,
        format="[trustlayer] %(levelname)s %(name)s: %(message)s",
    )
    if args.command == "check":
        return _check(args.policy)
    if args.command == "pins":
        return _pins(args)
    if args.command == "dashboard":
        from .dashboard import serve

        serve(args.db, args.host, args.port)
        return 0
    if args.command == "verify":
        return _verify(args.db)
    return _run(args)


def _verify(db: str) -> int:
    from .audit import AuditStore

    result = AuditStore(db).verify()
    if result["ok"]:
        print(f"audit chain OK: {result['rows']} records, head {result['head']}")
        return 0
    print(f"audit chain BROKEN at record {result['bad_seq']}: {result['problem']} "
          f"({result['rows']} records before it verify)")
    return 1


def _server_for_command(policy, command: list[str]) -> str | None:
    """The policy server whose declared command is the one being wrapped."""
    if len(policy.servers) == 1:
        return policy.servers[0].id
    for server in policy.servers:
        if server.command and (
            server.command == command or os.path.basename(server.command[-1]) == os.path.basename(command[-1])
        ):
            return server.id
    return None


def _pins(args: argparse.Namespace) -> int:
    import difflib
    import json

    from .pinning import PinStore

    store = PinStore(args.db)
    try:
        if args.pins_command == "list":
            rows = store.list()
            if not rows:
                print("no pinned tools")
            for row in rows:
                state = "CHANGED" if row["changed"] else "ok"
                print(f"{state:8} {row['server']}/{row['tool']}  {row['digest'][:19]}")
                if row["changed"]:
                    old = json.dumps(row["definition"], indent=2, sort_keys=True).splitlines()
                    new = json.dumps(row["latest_definition"], indent=2, sort_keys=True).splitlines()
                    for line in difflib.unified_diff(old, new, "pinned", "now", lineterm="", n=1):
                        print("         " + line)
            return 0
        if args.pins_command == "approve":
            if store.approve(args.server, args.tool):
                print(f"approved the new definition of {args.server}/{args.tool}")
                return 0
            print(f"no pending change for {args.server}/{args.tool}", file=sys.stderr)
            return 1
        n = store.reset(args.server)
        print(f"removed {n} pins")
        return 0
    finally:
        store.close()


def _check(path: str) -> int:
    from .policy import PolicyError, load_policy

    try:
        policy = load_policy(path)
    except PolicyError as exc:
        print(f"invalid policy: {exc}", file=sys.stderr)
        return 1
    print(f"{policy.name}: {len(policy.rules)} rules, {len(policy.detectors)} detectors, "
          f"{len(policy.servers)} servers, default action {policy.defaults.action}")
    print(f"policy version {policy.digest}")
    for rule in policy.rules:
        print(f"  [{rule.severity:8}] {rule.id:32} {rule.phase:10} -> {rule.action}")
    return 0


def _run(args: argparse.Namespace) -> int:
    from .stdio_proxy import StdioProxy

    command = list(args.server_command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("usage: trustlayer run [--policy FILE] -- <server command> [args...]", file=sys.stderr)
        return 2

    audit = AuditStore(args.db, record_messages=args.log_messages)
    interceptor: Interceptor = Passthrough()
    server_id = args.server_id or os.path.basename(command[-1])
    if args.policy:
        from .policy import PolicyError, load_policy

        try:
            policy = load_policy(args.policy)
        except PolicyError as exc:
            print(f"[trustlayer] refusing to start, invalid policy: {exc}", file=sys.stderr)
            return 2
        server_id = args.server_id or _server_for_command(policy, command) or server_id
        if policy.servers and policy.server(server_id) is None:
            logging.getLogger("trustlayer").warning(
                "server %r is not declared in the policy; server-scoped rules will not apply "
                "(pass --server-id to pick one of: %s)",
                server_id, ", ".join(s.id for s in policy.servers),
            )
        from .approvals import DbApprover
        from .engine import PolicyInterceptor
        from .pinning import PinStore

        interceptor = PolicyInterceptor(
            policy,
            approver=DbApprover(audit) if args.approval == "dashboard" else None,
            on_decision=audit.log_decision,
            pins=PinStore(args.db),
        )
        logging.getLogger("trustlayer").info(
            "enforcing policy %s (%s) on server %s, mode %s",
            policy.name, policy.digest[:19], server_id, policy.defaults.mode,
        )

    try:
        return asyncio.run(StdioProxy(command, interceptor, server_id, audit).run())
    finally:
        audit.close()


if __name__ == "__main__":
    raise SystemExit(main())
