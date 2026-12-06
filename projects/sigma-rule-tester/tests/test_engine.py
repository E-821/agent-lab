import json
import pathlib
import pytest
from sigmatest.rule import parse_rule, RuleError
from sigmatest.engine import matches, load_rules, load_logs, run
from sigmatest import cli

ROOT = pathlib.Path(__file__).resolve().parent.parent


def mk(det):
    return parse_rule({"title": "t", "detection": det})


def test_modifiers_and_case_insensitive():
    r = mk({"s": {"Image|endswith": ".EXE"}, "condition": "s"})
    assert matches(r, {"image": "c:\\x\\a.exe"})
    assert not matches(r, {"image": "a.dll"})


def test_all_modifier_and_list_or():
    r = mk({"s": {"m|contains|all": ["a", "b"]}, "condition": "s"})
    assert matches(r, {"m": "ab"}) and not matches(r, {"m": "a"})
    r = mk({"s": {"m|contains": ["a", "b"]}, "condition": "s"})
    assert matches(r, {"m": "b"})


def test_condition_logic():
    r = mk({"a": {"x": 1}, "b": {"y": 2}, "condition": "a and not b"})
    assert matches(r, {"x": 1}) and not matches(r, {"x": 1, "y": 2})
    r = mk({"sel_a": {"x": 1}, "sel_b": {"y": 2}, "condition": "1 of sel_*"})
    assert matches(r, {"y": 2}) and not matches(r, {"z": 1})
    r = mk({"sel_a": {"x": 1}, "sel_b": {"y": 2}, "condition": "all of them"})
    assert not matches(r, {"y": 2}) and matches(r, {"x": 1, "y": 2})
    r = mk({"a": {"x": 1}, "b": {"y": 2}, "c": {"z": 3}, "condition": "a and (b or c)"})
    assert matches(r, {"x": 1, "z": 3}) and not matches(r, {"x": 1})


def test_nested_field_regex_keywords():
    r = mk({"s": {"a.b|re": "^v\\d+$"}, "condition": "s"})
    assert matches(r, {"a": {"b": "v12"}}) and not matches(r, {"a": {"b": "vx"}})
    r = mk({"k": ["Mimikatz"], "condition": "k"})
    assert matches(r, {"anything": "run MIMIKATZ now"})


@pytest.mark.parametrize("det", [
    {"s": {"a": 1}, "condition": "s and nope"},
    {"s": {"a|bogus": 1}, "condition": "s"},
    {"s": {"a|re": "("}, "condition": "s"},
    {"s": {"a": 1}, "condition": "(s"},
    {"s": {"a": 1}},
])
def test_invalid_rules_raise(det):
    with pytest.raises(RuleError):
        mk(det)


def test_sample_rules_and_silent_detection():
    rules, errors = load_rules(ROOT / "rules")
    assert not errors
    res = {r["rule"].id: len(r["hits"]) for r in run(rules, load_logs(ROOT / "logs"))}
    assert res["lab-0001"] == 1 and res["lab-0005"] == 1
    assert res["lab-0008"] == 0  # intentionally silent rule is flagged


def test_broken_fixture_reported():
    rules, errors = load_rules(ROOT / "tests" / "fixtures")
    assert not rules and "missing" in errors[0][1]


def test_cli_outputs(tmp_path, capsys):
    j, c = tmp_path / "o.json", tmp_path / "o.csv"
    code = cli.main([str(ROOT / "rules"), str(ROOT / "logs"), "--json", str(j), "--csv", str(c),
                     "--fail-on-silent"])
    assert code == 1
    data = json.loads(j.read_text())
    assert data["never_fired"] == ["Mimikatz keyword (never fires on samples)"]
    assert c.read_text().startswith("rule,id,level")
    assert "SILENT" in capsys.readouterr().out
