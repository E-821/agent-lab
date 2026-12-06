"""Regression tests for reviewer findings (one section per finding)."""
import json
import pytest
from sigmatest.rule import parse_rule, RuleError
from sigmatest.engine import matches, load_logs, load_rules
from sigmatest import cli


def mk(det):
    return parse_rule({"title": "t", "detection": det})


# 3. flat dotted keys
def test_flat_dotted_key():
    r = mk({"s": {"a.b": 1}, "condition": "s"})
    assert matches(r, {"a.b": 1})
    assert matches(r, {"A.B": 1})
    assert matches(r, {"a": {"b": 1}})
    assert not matches(r, {"a.b": 2})


def test_partially_flat_key():
    r = mk({"s": {"a.b.c": 1}, "condition": "s"})
    assert matches(r, {"a": {"b.c": 1}})
    assert matches(r, {"a.b": {"c": 1}})


