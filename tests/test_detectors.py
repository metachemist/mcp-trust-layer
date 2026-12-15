import base64

from trustlayer.detectors import redact, scan
from trustlayer.policy import Detector

KEY = "AKIAIOSFODNN7EXAMPLE"


def det(**kw):
    return {"aws": Detector.model_validate({"regex": "AKIA[0-9A-Z]{16}", **kw})}


def test_plain_only_by_default():
    assert scan(KEY, det()) == {"aws": 1}
    assert scan(base64.b64encode(KEY.encode()).decode(), det()) == {}
    assert scan("AKIAIOSFO\nDNN7EXAMPLE", det()) == {}


def test_base64_view():
    d = det(decode=["base64"])
    for enc in (base64.b64encode, base64.urlsafe_b64encode):
        token = enc(f"id={KEY}".encode()).decode()
        assert scan(f"backup: {token}", d) == {"aws": 1}
        assert redact(f"backup: {token} end", d)[0] == "backup: [REDACTED:aws] end"
    assert scan(base64.b64encode(KEY.encode()).decode().rstrip("="), d) == {"aws": 1}  # unpadded


def test_base64_view_ignores_binary_and_noise():
    d = det(decode=["base64"])
    png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="
    assert scan(png, d) == {}
    assert scan("ABCDEFGHIJKLMNOPQRST1234", d) == {}


def test_joined_view_and_redaction_span():
    d = det(decode=["joined"])
    assert scan("AKIA IOSF ODNN\n7EXA MPLE", d) == {"aws": 1}
    out, found = redact("key: AKIAIOSFO\nDNN7EXAMPLE, ok", d)
    assert out == "key: [REDACTED:aws], ok" and found == {"aws": 1}


def test_no_double_count_when_views_overlap():
    d = det(decode=["base64", "joined"])
    assert scan(f"{KEY} and {KEY}", d) == {"aws": 2}
    assert redact(KEY, d)[0] == "[REDACTED:aws]"
