"""Regex detectors: find and redact secrets, personal data and injection markers.

Findings report the detector name and a count, never the matched value, so
they are safe to write to the audit log.

A detector can also look at disguised forms of the text (``decode`` in the
policy): base64 tokens are decoded and scanned, and the text is scanned again
with whitespace removed, so a key split over several lines is still found.
When redacting, the disguised span in the original text is what gets replaced.
"""

from __future__ import annotations

import base64
import binascii
import re
from collections import Counter
from typing import Any, Iterator

from .policy import Detector

# Long runs of base64 / base64url characters, optionally padded.
_B64_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_WS = re.compile(r"\s+")


def _decode_b64(token: str) -> str | None:
    raw = token.rstrip("=")
    for alphabet in ("std", "url"):
        try:
            padded = raw + "=" * (-len(raw) % 4)
            data = (base64.b64decode(padded, validate=True) if alphabet == "std"
                    else base64.urlsafe_b64decode(padded))
            text = data.decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        if text and sum(ch.isprintable() or ch in "\n\r\t" for ch in text) / len(text) > 0.95:
            return text
    return None


def _spans(text: str, det: Detector) -> Iterator[tuple[int, int]]:
    """Spans of the original text that contain a match, in any enabled view."""
    found: list[tuple[int, int]] = [m.span() for m in det.pattern.finditer(text) if m.end() > m.start()]
    if "joined" in det.decode:
        # Map every character of the whitespace-free text back to its original index.
        index = [i for i, ch in enumerate(text) if not ch.isspace()]
        joined = "".join(text[i] for i in index)
        for m in det.pattern.finditer(joined):
            if m.end() > m.start():
                span = (index[m.start()], index[m.end() - 1] + 1)
                if not any(s <= span[0] and span[1] <= e for s, e in found):
                    found.append(span)
    if "base64" in det.decode:
        for tok in _B64_TOKEN.finditer(text):
            decoded = _decode_b64(tok.group())
            if decoded and det.pattern.search(decoded):
                if not any(s <= tok.start() and tok.end() <= e for s, e in found):
                    found.append(tok.span())
    return iter(sorted(found))


def scan_text(text: str, detectors: dict[str, Detector]) -> Counter[str]:
    found: Counter[str] = Counter()
    for name, det in detectors.items():
        n = sum(1 for _ in _spans(text, det))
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
        spans = list(_spans(text, det))
        merged: list[list[int]] = []
        for s, e in spans:  # overlapping spans become one replacement
            if merged and s <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], e)
            else:
                merged.append([s, e])
        for s, e in reversed(merged):
            text = text[:s] + f"[REDACTED:{name}]" + text[e:]
        if merged:
            found[name] += len(merged)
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
