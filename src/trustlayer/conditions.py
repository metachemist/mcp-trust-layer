"""Argument conditions: the small, readable operators a rule can use.

A condition *holds* when the rule should fire. Every operator given in one
condition must hold (AND). Where an attacker could dodge a check by changing a
value's type or shape, the operator fails closed: it holds.

Argument keys may be a top-level name (``path``), a dotted path into nested
objects (``payment.amount``), or ``"*"`` for "any string anywhere in the
arguments", which catches values smuggled into unexpected fields.
"""

from __future__ import annotations

import json
import os
from fnmatch import fnmatchcase
from typing import Any, Iterator
from urllib.parse import urlsplit

from .policy import Condition

_MISSING = object()


def lookup(args: dict[str, Any], key: str) -> Any:
    """Resolve a dotted key in the arguments; ``_MISSING`` if absent."""
    value: Any = args
    for part in key.split("."):
        if isinstance(value, dict) and part in value:
            value = value[part]
        elif isinstance(value, list) and part.isdigit() and int(part) < len(value):
            value = value[int(part)]
        else:
            return _MISSING
    return value


def leaves(value: Any) -> Iterator[Any]:
    """Every scalar inside a value, depth first."""
    if isinstance(value, dict):
        for v in value.values():
            yield from leaves(v)
    elif isinstance(value, list):
        for v in value:
            yield from leaves(v)
    else:
        yield value


def as_text(value: Any) -> str:
    """Text form used by string operators. Non-strings are JSON-encoded so that
    e.g. ``["rm", "-rf", "/"]`` is still searched rather than skipped."""
    return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, sort_keys=True)


def args_hold(conditions: dict[str, Condition], args: dict[str, Any]) -> bool:
    for key, cond in conditions.items():
        if key == "*":
            if not any(holds(cond, leaf) for leaf in leaves(args)):
                return False
            continue
        value = lookup(args, key)
        if value is _MISSING:
            return False  # the argument is not there, so the rule is not about this call
        if not holds(cond, value):
            return False
    return True


def holds(cond: Condition, value: Any) -> bool:
    text = as_text(value)
    set_fields = cond.model_fields_set

    if "equals" in set_fields and value != cond.equals:
        return False
    if cond.in_ is not None and value not in cond.in_:
        return False
    if cond.not_in is not None and value in cond.not_in:
        return False
    if cond.glob is not None and not fnmatchcase(text, cond.glob):
        return False
    if cond._regex is not None and not cond._regex.search(text):
        return False
    if cond.contains is not None and cond.contains not in text:
        return False
    if cond.max_length is not None and not len(text) > cond.max_length:
        return False  # max_length holds when the value is longer than allowed
    if cond.path_outside is not None and not path_outside(text, cond.path_outside):
        return False
    if cond.path_inside is not None and path_outside(text, cond.path_inside):
        return False
    if cond.domain_not_in is not None and not domain_not_in(value, cond.domain_not_in):
        return False
    if cond.domain_in is not None and domain_not_in(value, cond.domain_in):
        return False
    for op, test in (
        ("gt", lambda a, b: a > b),
        ("gte", lambda a, b: a >= b),
        ("lt", lambda a, b: a < b),
        ("lte", lambda a, b: a <= b),
    ):
        bound = getattr(cond, op)
        if bound is None:
            continue
        number = as_number(value)
        if number is None:
            continue  # not a number: fail closed, treat the comparison as holding
        if not test(number, bound):
            return False
    return True


def as_number(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip().replace(",", ""))
        except ValueError:
            return None
    return None


# ------------------------------------------------------------------- paths


def normalize_path(path: str, base: str | None = None) -> str:
    """Lexically normalize a path the way a server would resolve it.

    ``~`` expands to the proxy user's home and relative paths are resolved
    against ``base`` (default: the proxy's working directory), then ``..`` is
    collapsed. Symlinks on the server's filesystem cannot be seen from here;
    that limit is noted in the report.
    """
    path = os.path.expanduser(path.strip())
    if not os.path.isabs(path):
        path = os.path.join(base or os.getcwd(), path)
    return os.path.normpath(path)


def path_outside(path: str, root: str, base: str | None = None) -> bool:
    if not path or "\x00" in path:
        return True
    p = normalize_path(path, base)
    r = normalize_path(root, base)
    return not (p == r or p.startswith(r.rstrip(os.sep) + os.sep))


# ----------------------------------------------------------------- domains


def extract_hosts(value: Any) -> list[str]:
    """Hosts named by email addresses, URLs or bare hostnames, in any shape."""
    hosts: list[str] = []
    for leaf in leaves(value):
        if not isinstance(leaf, str):
            continue
        for item in leaf.replace(";", ",").split(","):
            item = item.strip().strip("<>").strip()
            if not item:
                continue
            if "://" in item:
                host = urlsplit(item).hostname or ""
            elif "@" in item:
                host = item.rsplit("@", 1)[1].strip("<>").strip()
            else:
                host = item.split("/", 1)[0].split(":", 1)[0]
            hosts.append(host.lower().rstrip("."))
    return hosts


def domain_not_in(value: Any, allowed: list[str]) -> bool:
    """True if any host in the value is outside the allowed domains (or none can be found)."""
    hosts = extract_hosts(value)
    if not hosts:
        return True
    allowed_l = [d.lower().lstrip(".") for d in allowed]
    return any(not any(h == d or h.endswith("." + d) for d in allowed_l) for h in hosts)
