"""Policy schema (trustlayer/v1): load, validate and compile a YAML policy.

One file describes servers, detectors and rules. Each rule says which checker
uses it (``runtime``, ``static`` or both) and which phase it applies to, so the
static scanner (module 2) can reuse the same file later.

Everything that can be checked at load time is: unknown keys, bad regexes,
references to undefined detectors, duplicate rule ids. A policy that fails
validation stops the proxy from starting rather than running half-enforced.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

Action = Literal["allow", "deny", "redact", "require_approval"]
Severity = Literal["info", "low", "medium", "high", "critical"]
Phase = Literal["request", "response", "definition"]
Target = Literal["runtime", "static"]
Category = Literal["read", "write", "delete", "payment", "network", "shell", "auth", "other"]

# Most restrictive first: the engine picks the first of these that any matching rule asks for.
ACTION_ORDER: tuple[Action, ...] = ("deny", "require_approval", "redact", "allow")

# Detectors the proxy computes itself rather than by regex.
BUILTIN_DETECTORS = {"definition.changed"}

_ID = re.compile(r"^[a-z0-9][a-z0-9._-]*$")


class PolicyError(Exception):
    pass


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


def _compile(pattern: str, flags: str) -> re.Pattern[str]:
    value = 0
    for ch in flags:
        try:
            value |= {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL}[ch]
        except KeyError:
            raise ValueError(f"unknown regex flag {ch!r} (use i, m, s)") from None
    try:
        return re.compile(pattern, value)
    except re.error as exc:
        raise ValueError(f"bad regex {pattern!r}: {exc}") from None


class Condition(_Strict):
    """A test on one argument value. Every operator given must hold (AND)."""

    equals: Any = None
    in_: list[Any] | None = Field(default=None, alias="in")
    not_in: list[Any] | None = None
    glob: str | None = None
    regex: str | None = None
    flags: str = ""
    contains: str | None = None
    path_outside: str | None = None
    path_inside: str | None = None
    domain_not_in: list[str] | None = None
    domain_in: list[str] | None = None
    max_length: int | None = None
    gt: float | None = None
    gte: float | None = None
    lt: float | None = None
    lte: float | None = None

    _regex: re.Pattern[str] | None = None

    @model_validator(mode="after")
    def _check(self) -> Condition:
        ops = self.model_dump(exclude={"flags"}, exclude_none=True, by_alias=True)
        if not ops and "equals" not in self.model_fields_set:
            raise ValueError("a condition needs at least one operator")
        if self.regex is not None:
            self._regex = _compile(self.regex, self.flags)
        return self


class InList(_Strict):
    in_: list[str] = Field(alias="in")


class Match(_Strict):
    server: str | None = None  # glob on server id
    tool: str | InList | None = None  # glob, or {in: [...]}
    method: str | None = None  # default: tools/call for request/response rules
    args: dict[str, Condition] = Field(default_factory=dict)
    annotations: dict[str, Any] = Field(default_factory=dict)


class Approval(_Strict):
    timeout_s: float = Field(default=120, gt=0)
    on_timeout: Literal["deny", "allow"] = "deny"


class Limit(_Strict):
    """Either at most ``calls`` matching calls, or at most ``max`` summed over arg ``sum_arg``,
    within a sliding window of ``per_s`` seconds (omit per_s for the whole proxy lifetime)."""

    calls: int | None = Field(default=None, gt=0)
    sum_arg: str | None = None
    max: float | None = None
    per_s: float | None = Field(default=None, gt=0)

    @model_validator(mode="after")
    def _check(self) -> Limit:
        if (self.calls is None) == (self.sum_arg is None):
            raise ValueError("a limit needs exactly one of 'calls' or 'sum_arg'")
        if self.sum_arg is not None and self.max is None:
            raise ValueError("'sum_arg' needs 'max'")
        return self


class Rule(_Strict):
    id: str
    description: str
    severity: Severity
    targets: list[Target] = Field(default_factory=lambda: ["runtime", "static"])
    phase: Phase = "request"
    category: Category | None = None
    match: Match = Field(default_factory=Match)
    detect: list[str] = Field(default_factory=list)
    action: Action
    message: str | None = None
    approval: Approval | None = None
    limit: Limit | None = None
    code_check: str | None = None  # for the static scanner: which guard should exist in code

    @field_validator("id")
    @classmethod
    def _id(cls, v: str) -> str:
        if not _ID.match(v):
            raise ValueError("rule ids are lowercase letters, digits, '.', '_' and '-'")
        return v

    @model_validator(mode="after")
    def _check(self) -> Rule:
        if self.action == "redact" and not self.detect:
            raise ValueError("a redact rule must list detectors under 'detect'")
        if self.action == "require_approval" and self.approval is None:
            self.approval = Approval()
        if self.phase == "definition" and self.action not in ("deny", "allow"):
            raise ValueError("definition rules can only deny (hide/block the tool) or allow")
        if self.phase == "response" and self.action == "require_approval":
            raise ValueError("response rules can allow, deny or redact; the call already ran")
        if "definition.changed" in self.detect and self.phase != "definition":
            raise ValueError("'definition.changed' only applies to definition rules")
        if self.limit is not None and self.phase != "request":
            raise ValueError("limits apply to request rules only")
        return self


class Detector(_Strict):
    regex: str
    flags: str = ""
    description: str | None = None
    # Extra views of the text to scan, for secrets an agent might disguise:
    #   base64: decode base64-looking tokens and scan the decoded text
    #   joined: scan the text with all whitespace removed (a key split across lines)
    decode: list[Literal["base64", "joined"]] = Field(default_factory=list)

    _compiled: re.Pattern[str] | None = None

    @model_validator(mode="after")
    def _check(self) -> Detector:
        self._compiled = _compile(self.regex, self.flags)
        return self

    @property
    def pattern(self) -> re.Pattern[str]:
        assert self._compiled is not None
        return self._compiled


class Server(_Strict):
    id: str
    transport: Literal["stdio", "http"] = "stdio"
    command: list[str] | None = None
    url: str | None = None
    trust: Literal["trusted", "untrusted"] = "untrusted"


class Defaults(_Strict):
    action: Literal["allow", "deny"] = "allow"
    on_engine_error: Literal["deny", "allow"] = "deny"
    # monitor: decide and log, but forward everything (for tuning false positives).
    mode: Literal["enforce", "monitor"] = "enforce"
    # Detectors applied to arguments before they are logged or shown to an approver.
    # Default: every detector named "secrets.*". Personal data such as an email
    # recipient stays visible, because the human deciding needs to see it.
    log_redact: list[str] | None = None


class Policy(_Strict):
    version: Literal["trustlayer/v1"]
    name: str
    defaults: Defaults = Field(default_factory=Defaults)
    servers: list[Server] = Field(default_factory=list)
    detectors: dict[str, Detector] = Field(default_factory=dict)
    rules: list[Rule] = Field(default_factory=list)

    digest: str = ""  # sha256 of the source file, set by load_policy

    @model_validator(mode="after")
    def _check(self) -> Policy:
        seen: set[str] = set()
        for rule in self.rules:
            if rule.id in seen:
                raise ValueError(f"duplicate rule id {rule.id!r}")
            seen.add(rule.id)
            for name in rule.detect:
                if name not in self.detectors and name not in BUILTIN_DETECTORS:
                    raise ValueError(f"rule {rule.id!r} uses undefined detector {name!r}")
        for name in self.defaults.log_redact or []:
            if name not in self.detectors:
                raise ValueError(f"defaults.log_redact names undefined detector {name!r}")
        ids = [s.id for s in self.servers]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate server id")
        return self

    def log_detectors(self) -> dict[str, Detector]:
        names = self.defaults.log_redact
        if names is None:
            return {n: d for n, d in self.detectors.items() if n.startswith("secrets.")}
        return {n: self.detectors[n] for n in names}

    def server(self, server_id: str) -> Server | None:
        return next((s for s in self.servers if s.id == server_id), None)

    def runtime_rules(self, phase: Phase) -> list[Rule]:
        return [r for r in self.rules if r.phase == phase and "runtime" in r.targets]


def parse_policy(text: str, source: str = "<policy>") -> Policy:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise PolicyError(f"{source}: not valid YAML: {exc}") from None
    if not isinstance(data, dict):
        raise PolicyError(f"{source}: a policy must be a YAML mapping")
    try:
        policy = Policy.model_validate(data)
    except ValidationError as exc:
        raise PolicyError(f"{source}:\n{_format_errors(exc)}") from None
    policy.digest = "sha256:" + hashlib.sha256(text.encode()).hexdigest()
    return policy


def load_policy(path: str | Path) -> Policy:
    path = Path(path)
    try:
        text = path.read_text()
    except OSError as exc:
        raise PolicyError(f"cannot read policy {path}: {exc}") from None
    return parse_policy(text, str(path))


def _format_errors(exc: ValidationError) -> str:
    lines = []
    for err in exc.errors():
        loc = ".".join(str(p) for p in err["loc"]) or "(top level)"
        lines.append(f"  {loc}: {err['msg']}")
    return "\n".join(lines)
