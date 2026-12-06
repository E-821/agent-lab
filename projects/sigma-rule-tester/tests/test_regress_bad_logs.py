"""Regression tests for reviewer findings (one section per finding)."""
import json
import pytest
from sigmatest.rule import parse_rule, RuleError
from sigmatest.engine import matches, load_logs, load_rules
from sigmatest import cli


def mk(det):
    return parse_rule({"title": "t", "detection": det})


# 5. malformed logs
def test_bad_json_file_does_not_abort(tmp_path):
    (tmp_path / "a.json").write_text('[{"x": 1}]')
    (tmp_path / "b.json").write_text("{bad")
    errs = []
    events = load_logs(tmp_path, errors=errs)
    assert len(events) == 1
    assert len(errs) == 1 and "b.json" in errs[0][0]


def test_bad_jsonl_line_skipped(tmp_path):
    (tmp_path / "a.jsonl").write_text('{"x": 1}\n{oops\n{"x": 2}\n')
    errs = []
    events = load_logs(tmp_path, errors=errs)
    assert [e["x"] for _, e in events] == [1, 2]
    assert len(errs) == 1 and "a.jsonl:2" in errs[0][0]


def test_missing_log_path_and_cli(tmp_path, capsys):
    errs = []
    assert load_logs(tmp_path / "nope", errors=errs) == [] and len(errs) == 1
    rules = tmp_path / "r"
    rules.mkdir()
    (rules / "r.yml").write_text("title: t\ndetection:\n  s:\n    x: 1\n  condition: s\n")
    logs = tmp_path / "l"
    logs.mkdir()
    (logs / "a.json").write_text('[{"x": 1}]')
    (logs / "b.json").write_text("{bad")
    code = cli.main([str(rules), str(logs)])
    out = capsys.readouterr().out
    assert code == 1
    assert "1 match(es)" in out and "b.json" in out


