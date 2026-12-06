"""Regression tests for reviewer findings (one section per finding)."""
import json
import pytest
from sigmatest.rule import parse_rule, RuleError
from sigmatest.engine import matches, load_logs, load_rules
from sigmatest import cli


def mk(det):
    return parse_rule({"title": "t", "detection": det})


# 2. list-valued event fields
def test_list_field_elements_match():
    r = mk({"s": {"a": "x"}, "condition": "s"})
    assert matches(r, {"a": ["x", "y"]})
    assert not matches(r, {"a": ["z"]})
    r = mk({"s": {"a|startswith": "y"}, "condition": "s"})
    assert matches(r, {"a": ["x", "yy"]})
    r = mk({"s": {"a|endswith": "y"}, "condition": "s"})
    assert matches(r, {"a": ["x", "yy"]})


def test_list_field_not_stringified():
    r = mk({"s": {"a|contains": "', '"}, "condition": "s"})
    assert not matches(r, {"a": ["x", "y"]})


def test_list_field_filter_not_bypassed():
    r = mk({"s": {"a": "x"}, "f": {"b": "y"}, "condition": "s and not f"})
    assert not matches(r, {"a": "x", "b": ["y"]})
    assert matches(r, {"a": "x", "b": ["q"]})


def test_list_field_all_modifier():
    r = mk({"s": {"a|contains|all": ["x", "y"]}, "condition": "s"})
    assert matches(r, {"a": ["x1", "y1"]})
    assert not matches(r, {"a": ["x1"]})


