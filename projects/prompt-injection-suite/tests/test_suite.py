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
