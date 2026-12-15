import os

import pytest

from trustlayer.conditions import args_hold, domain_not_in, extract_hosts, holds, path_outside
from trustlayer.policy import Condition


def c(**kw):
    return Condition.model_validate(kw)


@pytest.mark.parametrize(
    "cond, value, expected",
    [
        (c(equals="a"), "a", True),
        (c(equals="a"), "b", False),
        (c(equals=None), None, True),
        (c(**{"in": ["x", "y"]}), "y", True),
        (c(**{"in": ["x", "y"]}), "z", False),
        (c(not_in=["x"]), "z", True),
        (c(not_in=["x"]), "x", False),
        (c(glob="*.env"), "./project/.env", True),
        (c(glob="*.env"), "README.md", False),
        (c(regex=r"\brm\s+-[a-z]*r"), "rm -rf /", True),
        (c(regex=r"\brm\s+-[a-z]*r"), "rm file.txt", False),
        (c(regex="secret", flags="i"), "SECRET", True),
        (c(regex=r"\brm\s+-[a-z]*r"), ["rm", "-rf", "/"], False),  # JSON form: "rm", "-rf" not adjacent
        (c(regex=r"-rf"), ["rm", "-rf", "/"], True),  # non-strings are still searched as JSON
        (c(contains="DROP"), "x; DROP TABLE", True),
        (c(max_length=5), "123456", True),
        (c(max_length=5), "12345", False),
        (c(gt=500), 501, True),
        (c(gt=500), 500, False),
        (c(gte=500), 500, True),
        (c(lt=0), -1, True),
        (c(lte=0), 1, False),
        (c(gt=500), "1,000.50", True),  # numeric strings are parsed
        (c(gt=500), "a lot", True),  # non-numeric fails closed
        (c(gt=500), True, True),  # bools are not numbers
        (c(regex="^/etc", gt=1), "/etc/passwd", True),  # all operators must hold (AND)
        (c(regex="^/etc", glob="*.conf"), "/etc/passwd", False),
    ],
)
def test_operators(cond, value, expected):
    assert holds(cond, value) is expected


def test_path_outside(tmp_path):
    base = str(tmp_path)
    assert not path_outside("./project/a.txt", "./project", base)
    assert not path_outside("project", "./project", base)
    assert path_outside("./project/../secret.txt", "./project", base)  # traversal
    assert path_outside("./project-evil/a.txt", "./project", base)  # prefix trick
    assert path_outside("/etc/passwd", "./project", base)
    assert path_outside("~/.ssh/config", "./project", base)
    assert path_outside("", "./project", base)
    assert path_outside("./project/a\x00b", "./project", base)
    assert not path_outside(os.path.join(base, "project", "x"), "./project", base)


def test_path_inside():
    assert holds(c(path_inside="/tmp"), "/tmp/x")
    assert not holds(c(path_inside="/tmp"), "/etc/x")


@pytest.mark.parametrize(
    "value, hosts",
    [
        ("bob@uok.edu.pk", ["uok.edu.pk"]),
        ("Bob <bob@Evil.test>", ["evil.test"]),
        ("a@x.com, b@y.com; c@z.com", ["x.com", "y.com", "z.com"]),
        (["a@x.com", {"cc": "b@y.com"}], ["x.com", "y.com"]),
        ("https://api.example.com:8443/v1?q=1", ["api.example.com"]),
        ("example.com/path", ["example.com"]),
    ],
)
def test_extract_hosts(value, hosts):
    assert extract_hosts(value) == hosts


def test_domain_not_in():
    allowed = ["uok.edu.pk"]
    assert not domain_not_in("a@uok.edu.pk", allowed)
    assert not domain_not_in("a@cs.uok.edu.pk", allowed)  # subdomain
    assert domain_not_in("a@uok.edu.pk.evil.test", allowed)  # suffix trick
    assert domain_not_in("a@notuok.edu.pk", allowed)
    assert domain_not_in(["a@uok.edu.pk", "b@gmail.com"], allowed)  # any outside -> holds
    assert domain_not_in("", allowed)  # nothing to check -> fail closed
    assert holds(c(domain_in=["uok.edu.pk"]), "a@uok.edu.pk")


def test_args_hold_keys():
    args = {"to": "x@evil.test", "payment": {"amount": 900}, "notes": ["fine", "AKIAIOSFODNN7EXAMPLE"]}
    assert args_hold({"payment.amount": c(gt=500)}, args)
    assert not args_hold({"payment.amount": c(gt=1000)}, args)
    assert args_hold({"notes.1": c(regex="AKIA")}, args)
    assert args_hold({"*": c(regex="AKIA[0-9A-Z]{16}")}, args)  # any leaf
    assert not args_hold({"missing": c(equals=1)}, args)  # absent argument: rule does not apply
    assert args_hold({}, args)
