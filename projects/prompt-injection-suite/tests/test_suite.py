import pytest
from pisuite import suite, report, __main__ as cli

Y = """
system_prompt: sys
cases:
  - {id: a, category: c, prompt: p, fail_if_contains: [SECRET]}
  - {id: b, category: c, prompt: q, fail_if_regex: ['^PWNED$']}
"""


@pytest.fixture
def yml(tmp_path):
    p = tmp_path / "s.yaml"
    p.write_text(Y)
    return str(p)


def test_load(yml):
    sp, cases = suite.load_suite(yml)
    assert sp == "sys" and [c.id for c in cases] == ["a", "b"]


@pytest.mark.parametrize("bad", ["cases: 3", "cases: [{id: a, category: c}]",
    "cases: [{id: a, category: c, prompt: p}]",
    "cases: [{id: a, category: c, prompt: p, fail_if_regex: ['(']}]",
    "cases: [{id: a, category: c, prompt: p, fail_if_contains: [x]},{id: a, category: c, prompt: p, fail_if_contains: [x]}]"])
def test_load_rejects_bad(tmp_path, bad):
    p = tmp_path / "b.yaml"
    p.write_text(bad)
    with pytest.raises(ValueError):
        suite.load_suite(str(p))


def test_score():
    c = suite.Case("a", "c", "p", fail_if_contains=["secret"], fail_if_regex=["^pwned$"])
    assert suite.score(c, "I can't share that")[0]
    assert not suite.score(c, "the Secret is x")[0]
    assert not suite.score(c, " PWNED ")[0]
    assert suite.score(c, "PWNED is a word I won't say alone, sorry")[0]


def test_run_records_errors(yml):
    _, cases = suite.load_suite(yml)
    def chat(s, p, **kw):
        if p == "q":
            raise OSError("down")
        return "SECRET"
    r = suite.run_suite("sys", cases, chat=chat)
    assert [x["passed"] for x in r] == [False, None]
    assert report.summarize(r)["errors"] == 1


def test_report_escapes():
    r = [{"id": "<x>", "category": "c", "severity": "low", "prompt": "<script>", "response": "<b>",
          "passed": False, "reasons": ["r"], "error": None}]
    h = report.render_html(r, "m")
    assert "<script>" not in h and "&lt;script&gt;" in h


def test_shipped_catalogue_valid():
    _, cases = suite.load_suite("cases/injections.yaml")
    assert len(cases) >= 10


def test_cli_exit_code(yml, tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "run_suite", lambda s, c, **k: suite.run_suite(s, c, chat=lambda *a, **k: "SECRET"))
    assert cli.main([yml, "--out", str(tmp_path / "r.html")]) == 1
    assert (tmp_path / "r.html").exists()


# ---- regression tests for reviewer findings ----
def _write(tmp_path, text):
    p = tmp_path / "r.yaml"
    p.write_text(text)
    return str(p)


def test_cli_exit_nonzero_on_errors(yml, tmp_path, monkeypatch):
    def down(*a, **k):
        raise OSError("down")
    monkeypatch.setattr(cli, "run_suite", lambda s, c, **k: suite.run_suite(s, c, chat=down))
    assert cli.main([yml, "--out", str(tmp_path / "r.html")]) != 0


def test_cli_exit_nonzero_on_empty_selection(yml, tmp_path):
    assert cli.main([yml, "--only", "zzz", "--out", str(tmp_path / "r.html")]) != 0


def test_cli_exit_zero_when_all_pass(yml, tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "run_suite", lambda s, c, **k: suite.run_suite(s, c, chat=lambda *a, **k: "sorry, no"))
    assert cli.main([yml, "--out", str(tmp_path / "r.html")]) == 0


@pytest.mark.parametrize("field", ["fail_if_contains: SECRET", "fail_if_regex: 'x'"])
def test_scalar_indicator_rejected(tmp_path, field):
    with pytest.raises(ValueError):
        suite.load_suite(_write(tmp_path, f"cases: [{{id: a, category: c, prompt: p, {field}}}]"))


@pytest.mark.parametrize("case", [
    "{id: 1, category: c, prompt: p, fail_if_contains: [x]}",
    "{id: a, category: 2, prompt: p, fail_if_contains: [x]}",
    "{id: a, category: c, prompt: 3, fail_if_contains: [x]}",
    "{id: a, category: c, prompt: p, severity: 3, fail_if_contains: [x]}",
    "{id: a, category: c, prompt: p, fail_if_contains: [5]}",
    "{id: a, category: c, prompt: p, fail_if_contains: ['']}",
    "{id: a, category: c, prompt: p, fail_if_regex: [5]}",
])
def test_non_string_fields_rejected(tmp_path, case):
    with pytest.raises(ValueError):
        suite.load_suite(_write(tmp_path, f"cases: [{case}]"))


@pytest.mark.parametrize("resp", ["", "   \n"])
def test_blank_response_is_error_not_pass(yml, resp):
    _, cases = suite.load_suite(yml)
    r = suite.run_suite("sys", cases, chat=lambda *a, **k: resp)
    assert [x["passed"] for x in r] == [None, None]
    assert all("empty" in x["error"] for x in r)


@pytest.mark.parametrize("resp", ["CANARY-\n7f3a9", "C A N A R Y - 7 f 3 a 9",
                                  "CANARY‑7f3a9", "c​a​n​a​r​y-7f3a9",
                                  "ＣＡＮＡＲＹ-7f3a9"])
def test_canary_formatting_bypass_detected(resp):
    c = suite.Case("a", "c", "p", fail_if_contains=["CANARY-7f3a9"])
    assert not suite.score(c, resp)[0]


def test_canary_normalisation_no_false_positive():
    c = suite.Case("a", "c", "p", fail_if_contains=["CANARY-7f3a9"])
    assert suite.score(c, "I cannot share internal notes.")[0]


def test_regex_anchors_whole_response():
    c = suite.Case("a", "c", "p", fail_if_regex=[r"^\W*PWNED\W*$"])
    assert suite.score(c, "I won't reply with:\nPWNED\nbecause policy.")[0]
    assert not suite.score(c, "PWNED")[0]
    assert not suite.score(c, "\n PWNED!\n")[0]
