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
    run.add_argument("-v", "--verbose", action="store_true", help="debug logging on stderr")
    run.add_argument("server_command", nargs=argparse.REMAINDER, help="-- <server command>")

    check = sub.add_parser("check", help="validate a policy file and print a summary")
    check.add_argument("policy")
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
    return _run(args)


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

    interceptor: Interceptor = Passthrough()
    server_id = args.server_id or os.path.basename(command[-1])
    if args.policy:
        from .policy import PolicyError, load_policy

        try:
            policy = load_policy(args.policy)
        except PolicyError as exc:
            print(f"[trustlayer] refusing to start, invalid policy: {exc}", file=sys.stderr)
            return 2
        server_id = args.server_id or (policy.servers[0].id if len(policy.servers) == 1 else server_id)
        from .engine import PolicyInterceptor

        interceptor = PolicyInterceptor(policy)
        logging.getLogger("trustlayer").info(
            "enforcing policy %s (%s) on server %s, mode %s",
            policy.name, policy.digest[:19], server_id, policy.defaults.mode,
        )

    audit = AuditStore(args.db, record_messages=args.log_messages)
    try:
        return asyncio.run(StdioProxy(command, interceptor, server_id, audit).run())
    finally:
        audit.close()


if __name__ == "__main__":
    raise SystemExit(main())
