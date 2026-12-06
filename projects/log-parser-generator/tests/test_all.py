import re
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


# ---- regression tests for reviewer findings --------------------------------
import time, io, urllib.request
from logparsegen import llm


def test_redos_alternation_is_rejected_statically():
    with pytest.raises(ValueError, match="ReDoS"):
        ev.check_safe(r"(?P<x>(?:a|a)+$)")


@pytest.fixture
def no_static_check(monkeypatch):
    """Simulate a ReDoS pattern that slips past the static check: the child-process timeout
    must still bound the run."""
    monkeypatch.setattr(ev, "_risky", lambda *a, **k: False)


def test_redos_alternation_is_bounded_by_timeout(no_static_check):
    t = time.perf_counter()
    r = ev.evaluate(r"(?P<x>(?:a|a)+$)", ["a" * 40 + "b"], timeout_s=0.3)
    assert time.perf_counter() - t < 5
    assert r.matched == 0 and r.timeouts == 1 and r.slow == 1
    assert r.failures == ["a" * 40 + "b"]


def test_evaluate_continues_after_timeout(no_static_check):
    r = ev.evaluate(r"(?P<x>(?:a|a)+$)", ["a" * 40 + "b", "aaa"], timeout_s=0.3)
    assert (r.matched, r.timeouts, r.total) == (1, 1, 2)


@pytest.mark.parametrize("ok", [r"(?P<ip>\d+(?:\.\d+){3})", r"(?P<d>(?:\d+,){2}\d+)",
                                r"(?P<t>(?:\w+ ){1,3}x)"])
def test_bounded_repeat_of_quantified_group_allowed(ok):
    ev.check_safe(ok)


@pytest.mark.parametrize("bad", [r"(?P<x>(?:\d+\.)+)", r"(?P<x>(\w+\s?){2,})"])
def test_unbounded_nested_still_rejected(bad):
    with pytest.raises(ValueError):
        ev.check_safe(bad)


class _Resp(io.BytesIO):
    def __enter__(self): return self
    def __exit__(self, *a): pass


@pytest.mark.parametrize("body", [b'{"error":"model not found"}', b"<html>nope</html>",
                                  b'{"response": 5}', b"[]"])
def test_llm_bad_bodies_become_runtimeerror(monkeypatch, body):
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: _Resp(body))
    with pytest.raises(RuntimeError) as e:
        llm.chat("x")
    if b"model not found" in body:
        assert "model not found" in str(e.value)


def test_cli_missing_file_clean_error():
    with pytest.raises(SystemExit) as e:
        main(["/nonexistent/x.log"])
    assert isinstance(e.value.code, str) and "x.log" in e.value.code


@pytest.mark.parametrize("n", ["0", "-1"])
def test_cli_bad_train(tmp_path, n):
    f = tmp_path / "l.log"; f.write_text("a b\nc d\n")
    with pytest.raises(SystemExit) as e:
        main([str(f), "--train", n, "--offline"])
    assert e.value.code != 0


@pytest.mark.parametrize("pat", [".*", "(?P<all>.*)", r"(?P<a>[\s\S]*)", r"(?s).*", "^a$"])
def test_match_everything_or_no_fields_rejected(pat):
    with pytest.raises(ValueError):
        ev.check_safe(pat)


def test_cli_permissive_llm_pattern_fails(tmp_path, capsys):
    f = tmp_path / "l.log"; f.write_text("\n".join(LINES[:2] * 3))
    with pytest.raises(SystemExit) as e:
        main([str(f), "--train", "2", "--rounds", "1"], chat=lambda p: "```regex\n.*\n```")
    assert "no valid" in str(e.value.code)


def test_overlong_line_reported_as_skipped():
    r = ev.evaluate(r"(?P<x>a+)", ["a" * (ev.MAX_LINE + 1), "aa"])
    assert (r.matched, r.skipped) == (1, 1) and r.total == 2


def test_extract_skips_preamble_and_keeps_multiline_verbose():
    assert generator.extract_regex("Sure, the regex is:\n^a$") == "^a$"
    assert generator.extract_regex("Here you go:\n`^(?P<a>b+)$`") == "^(?P<a>b+)$"
    fenced = "```regex\n(?x) (?P<a>\\d+)  # num\n  \\s (?P<b>\\w+)\n```"
    assert generator.extract_regex(fenced).count("\n") == 1
    assert generator.extract_regex(fenced).endswith(r"(?P<b>\w+)")



# ---- regression tests for the second review ----
import io, json as _json, urllib.error
from logparsegen import generator as gen, llm, __main__ as cli


def test_crlf_log_lines_match(tmp_path):
    p = tmp_path / "w.log"
    p.write_bytes(b"".join(b"user%d login ok\r\n" % i for i in range(8)))
    assert cli.main([str(p), "--train", "4", "--offline"]) == 0


def test_ollama_http_error_body_is_reported(monkeypatch):
    def boom(*a, **k):
        raise urllib.error.HTTPError("u", 404, "Not Found", {}, io.BytesIO(b'{"error":"model \'typo\' not found"}'))
    monkeypatch.setattr(llm.urllib.request, "urlopen", boom)
    with pytest.raises(RuntimeError, match="model 'typo' not found"):
        llm.chat("p")


def test_probe_check_is_timeout_protected(no_static_check):
    t = time.perf_counter()
    with pytest.raises(ValueError, match="too slow"):
        ev.check_safe(r"(?P<x>(?:\S|\S|\S|\S|\S)*z)", timeout_s=0.3)
    assert time.perf_counter() - t < 5


@pytest.mark.parametrize("p", [r"(?P<line>.+)", r"(?P<a>\S.*)", r"(?P<a>[^\n]+)", r"(?P<a>.*)"])
def test_catch_all_patterns_rejected(p):
    with pytest.raises(ValueError, match="arbitrary text"):
        ev.check_safe(p)


@pytest.mark.parametrize("bad", [r"(?P<x>((a+))+$)", r"(?P<x>((?:a+)b?)+)", r"(?P<x>(?:(a+)|b)+)"])
def test_nested_repeat_through_extra_groups_rejected(bad):
    with pytest.raises(ValueError, match="ReDoS"):
        ev.check_safe(bad)


@pytest.mark.parametrize("ok", [r"(?P<v>(?:[+-]\d)+) end", r"(?P<n>(?:[*]x)+) end"])
def test_quantifier_chars_in_class_are_not_nested(ok):
    ev.check_safe(ok)


@pytest.mark.parametrize("tag", ["py", "text", "regexp", "", "regex"])
def test_any_fence_info_string_is_skipped(tag):
    assert gen.extract_regex(f"```{tag}\n(?P<ts>\\d+) x\n```") == r"(?P<ts>\d+) x"


def test_worker_crash_is_fed_back_not_fatal(monkeypatch):
    calls = []
    def fake_eval(pat, samples):
        calls.append(pat)
        if len(calls) == 1:
            raise RuntimeError("regex worker died unexpectedly")
        return ev.Report(total=1, matched=1)
    monkeypatch.setattr(gen, "evaluate", fake_eval)
    pat, rep, rnd = gen.generate(["x"], chat=lambda p: "```regex\n(?P<a>x)\n```", max_rounds=3)
    assert rnd == 2 and rep.coverage == 1.0


def test_offline_baseline_handles_one_and_two_digit_days():
    samples = ["Dec  9 23:59:59 web01 sshd[1]: ok", "Dec 10 00:00:01 web01 sshd[2]: ok"]
    rx = re.compile(gen.baseline_regex(samples))
    assert all(rx.fullmatch(s) for s in samples)


def test_many_timeouts_stop_early(no_static_check):
    t = time.perf_counter()
    lines = ["a" * 40 + "b"] * 20
    r = ev.evaluate(r"(?P<x>(?:a|a)+$)", lines, timeout_s=0.2, max_timeouts=2)
    assert time.perf_counter() - t < 5
    assert r.timeouts == 2 and r.matched == 0 and len(r.failures) == 20 and r.skipped == 18
