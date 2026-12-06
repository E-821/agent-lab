"""Regression tests for reviewer findings (one section per finding)."""
import json
import pytest
from sigmatest.rule import parse_rule, RuleError
from sigmatest.engine import matches, load_logs, load_rules
from sigmatest import cli


def mk(det):
    return parse_rule({"title": "t", "detection": det})


# 7. glob brackets are literal
def test_equals_brackets_literal():
    r = mk({"s": {"p": "C:\\[x]\\*"}, "condition": "s"})
    assert matches(r, {"p": "C:\\[x]\\foo"})
    assert not matches(r, {"p": "C:\\x\\foo"})
    r = mk({"s": {"p": "a[bc]?"}, "condition": "s"})
    assert matches(r, {"p": "a[bc]d"})
    assert not matches(r, {"p": "abd"})
