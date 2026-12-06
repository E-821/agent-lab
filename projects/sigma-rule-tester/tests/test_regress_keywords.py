"""Regression tests for reviewer findings (one section per finding)."""
import json
import pytest
from sigmatest.rule import parse_rule, RuleError
from sigmatest.engine import matches, load_logs, load_rules
from sigmatest import cli


def mk(det):
    return parse_rule({"title": "t", "detection": det})


# 4. keyword search
def test_keyword_non_ascii():
    r = mk({"k": ["é"], "condition": "k"})
    assert matches(r, {"a": "caf\u00e9"})


def test_keyword_ignores_keys_and_punctuation():
    r = mk({"k": ["a"], "condition": "k"})
    assert not matches(r, {"a": "zzz"})
    r = mk({"k": ['":'], "condition": "k"})
    assert not matches(r, {"a": "zzz"})


def test_keyword_searches_nested_and_lists():
    r = mk({"k": ["needle"], "condition": "k"})
    assert matches(r, {"a": {"b": ["xx", "a NEEDLE b"]}})
    assert matches(r, {"a": 1, "b": [{"c": "needle"}]})


