"""Regression tests for reviewer findings (one section per finding)."""
import json
import pytest
from sigmatest.rule import parse_rule, RuleError
from sigmatest.engine import matches, load_logs, load_rules
from sigmatest import cli


def mk(det):
    return parse_rule({"title": "t", "detection": det})


# 1. empty selection must be rejected, not match everything
@pytest.mark.parametrize("body", [{}, [], [{}]])
def test_empty_selection_rejected(body):
    with pytest.raises(RuleError):
        mk({"s": body, "condition": "s"})


