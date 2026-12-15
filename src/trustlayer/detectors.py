"""Regex detectors: find and redact secrets, personal data and injection markers.

Findings report the detector name and a count, never the matched value, so
they are safe to write to the audit log.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from .policy import Detector


def scan_text(text: str, detectors: dict[str, Detector]) -> Counter[str]:
    found: Counter[str] = Counter()
    for name, det in detectors.items():
        n = sum(1 for _ in det.pattern.finditer(text))
        if n:
            found[name] += n
    return found


def scan(value: Any, detectors: dict[str, Detector]) -> Counter[str]:
    """Run detectors over every string inside a JSON value (keys included)."""
    found: Counter[str] = Counter()
    if isinstance(value, str):
        found += scan_text(value, detectors)
    elif isinstance(value, dict):
        for k, v in value.items():
            found += scan_text(str(k), detectors)
            found += scan(v, detectors)
    elif isinstance(value, list):
        for v in value:
            found += scan(v, detectors)
    return found


def redact_text(text: str, detectors: dict[str, Detector], found: Counter[str]) -> str:
    for name, det in detectors.items():
        text, n = det.pattern.subn(f"[REDACTED:{name}]", text)
        if n:
            found[name] += n
    return text


def redact(value: Any, detectors: dict[str, Detector], found: Counter[str] | None = None) -> tuple[Any, Counter[str]]:
    """Return a copy of a JSON value with every detector match replaced, plus counts."""
    found = Counter() if found is None else found
    if isinstance(value, str):
        return redact_text(value, detectors, found), found
    if isinstance(value, dict):
        return {k: redact(v, detectors, found)[0] for k, v in value.items()}, found
    if isinstance(value, list):
        return [redact(v, detectors, found)[0] for v in value], found
    return value, found
