"""Regression tests for reviewer findings (one section per finding)."""
import json
import pytest
from sigmatest.rule import parse_rule, RuleError
from sigmatest.engine import matches, load_logs, load_rules
from sigmatest import cli


def mk(det):
    return parse_rule({"title": "t", "detection": det})


# 6. regex end anchor
def test_regex_dollar_not_before_trailing_newline():
    r = mk({"s": {"a|re": "^abc$"}, "condition": "s"})
    assert matches(r, {"a": "abc"})
    assert not matches(r, {"a": "abc\n"})


def test_regex_dollar_edge_cases():
    r = mk({"s": {"a|re": r"[$]x|\$y$"}, "condition": "s"})
    assert matches(r, {"a": "$x"})
    assert matches(r, {"a": "$y"})
    assert not matches(r, {"a": "$y\n"})


