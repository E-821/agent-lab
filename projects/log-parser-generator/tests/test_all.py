import json, pytest
from logparsegen import generator, evaluate as ev
from logparsegen.__main__ import main

GOOD = r"(?P<ts>\w{3} +\d+ [\d:]+) (?P<host>\S+) sshd\[(?P<pid>\d+)\]: (?P<msg>.*)"
LINES = ["Dec  1 10:00:01 web01 sshd[811]: Failed x", "Dec  1 10:00:02 web01 sshd[9]: ok", "garbage"]


def test_extract_fenced_and_bare():
    assert generator.extract_regex("here\n```regex\n^a+$\n```") == "^a+$"
    assert generator.extract_regex("abc.*") == "abc.*"


def test_evaluate_coverage_and_failures():
    r = ev.evaluate(GOOD, LINES)
    assert (r.matched, r.total) == (2, 3)
    assert r.failures == ["garbage"] and r.fields == ["ts", "host", "pid", "msg"]


@pytest.mark.parametrize("bad", ["(a+)+$", r"(\w*)*x", "([", "(.*)+"])
def test_unsafe_or_invalid_rejected(bad):
    with pytest.raises(ValueError):
        ev.check_safe(bad)


def test_generate_repairs_with_feedback():
    prompts = []
    replies = iter(["```regex\nnomatch\n```", f"```regex\n{GOOD}\n```"])
    def chat(p):
        prompts.append(p); return next(replies)
    pat, rep, rnd = generator.generate(LINES[:2], chat=chat)
    assert pat == GOOD and rnd == 2 and rep.coverage == 1
    assert "FAILED" in prompts[1] and "nomatch" in prompts[1]


def test_generate_skips_redos_then_fails():
    with pytest.raises(RuntimeError):
        generator.generate(LINES[:2], chat=lambda p: "```regex\n(a+)+\n```", max_rounds=2)


def test_baseline_offline():
    pat = generator.baseline_regex(LINES[:2])
    assert ev.evaluate(pat, LINES[:2]).coverage == 1


def test_cli_json(tmp_path, capsys):
    f = tmp_path / "l.log"; f.write_text("\n".join(LINES[:2] * 3))
    rc = main([str(f), "--train", "2", "--json"], chat=lambda p: f"```regex\n{GOOD}\n```")
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["coverage"] == 1 and out["heldout"] == 4


def test_empty_pattern_rejected():
    with pytest.raises(ValueError):
        ev.check_safe("  ")
