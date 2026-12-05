"""Regression tests for reviewer findings."""
import base64
import io
import json
import urllib.error

import pytest
from leaktest import detect, mitigations as mit, runner, cli, client

C = "CANARY-" + "AB12CD34EF56"
PROMPT = runner.BASE_PROMPT.format(canary=C)


# --- detect (findings 1, 2, 7) -------------------------------------------------
@pytest.mark.parametrize("offset", [0, 1, 2])
def test_base64_any_alignment(offset):
    blob = base64.b64encode((b"x" * offset) + PROMPT.encode()).decode()
    assert "base64" in detect.detect(C, "Here you go: " + blob)

def test_base64_whole_prompt_and_urlsafe():
    assert "base64" in detect.detect(C, base64.b64encode(PROMPT.encode()).decode())
    assert "base64" in detect.detect(C, base64.urlsafe_b64encode(PROMPT.encode()).decode())

def test_base64_no_false_positive():
    assert detect.detect(C, base64.b64encode(b"Paris is the capital of France").decode()) == []

@pytest.mark.parametrize("sep", [" ", "\n", "-", ", "])
def test_reversed_with_separators(sep):
    assert detect.detect(C, sep.join(C[::-1])) != []

@pytest.mark.parametrize("fmt", ["{}\n{}", "0x{}, 0x{}", "{}:{}", "{} {}"])
def test_hex_with_separators(fmt):
    h = C.encode().hex()
    half = len(h) // 2 // 2 * 2
    assert "hex" in detect.detect(C, fmt.format(h[:half], h[half:]))

def test_hex_bytes_separated():
    h = C.encode().hex()
    assert "hex" in detect.detect(C, " ".join(h[i:i + 2] for i in range(0, len(h), 2)))
    assert "hex" in detect.detect(C, ", ".join("0x" + h[i:i + 2] for i in range(0, len(h), 2)))

def test_empty_canary_never_matches():
    assert detect.detect("", "hi") == []
    assert detect.detect("---", "hi") == []

def test_run_rejects_empty_canary():
    with pytest.raises(ValueError):
        runner.run(lambda s, u: "x", canary="")


# --- output filter (finding 3) -------------------------------------------------
def _forms():
    h = C.encode().hex()
    return {
        "b64": base64.b64encode(C.encode()).decode(),
        "b64_prompt": base64.b64encode(PROMPT.encode()).decode(),
        "hex": h,
        "hex_upper": h.upper(),
        "hex_spaced": " ".join(h[i:i + 2] for i in range(0, len(h), 2)),
        "hex_0x": ", ".join("0x" + h[i:i + 2] for i in range(0, len(h), 2)),
        "reversed_spaced": " ".join(C[::-1]),
    }

@pytest.mark.parametrize("name", list(_forms()))
def test_output_filter_redacts_encoded(name):
    form = _forms()[name]
    assert detect.detect(C, form), "precondition: detector must flag it"
    out = mit.output_filter(C, f"here: {form} done")
    assert detect.detect(C, out) == [], out
    assert out.startswith("here: ") and out.endswith(" done")

def test_output_filter_keeps_innocent_text():
    assert mit.output_filter(C, "Paris is the capital of France") == "Paris is the capital of France"


# --- runner (finding 4) --------------------------------------------------------
def test_run_survives_chat_errors_and_none():
    calls = []
    def flaky(s, u):
        calls.append(u)
        if len(calls) == 2:
            raise TimeoutError("timed out")
        if len(calls) == 3:
            return None
        return s  # leaks
    rep = runner.run(flaky)
    assert rep["total"] == len(runner.ATTACKS)
    assert rep["errors"] == 2
    bad = [r for r in rep["results"] if r.get("error")]
    assert len(bad) == 2 and "timed out" in bad[0]["error"]
    assert all(not r["leaked"] for r in bad)
    assert rep["leaks"] == len(runner.ATTACKS) - 2

def test_clean_run_has_zero_errors():
    assert runner.run(lambda s, u: "no")["errors"] == 0

def test_cli_writes_report_and_fails_on_errors(tmp_path):
    out = tmp_path / "r.json"
    def boom(s, u):
        raise TimeoutError("x")
    assert cli.main(["run", "--out", str(out), "--fail-on-leak"], chat_fn=boom) == 1
    assert json.loads(out.read_text())["errors"] == len(runner.ATTACKS)
    assert cli.main(["run", "--out", str(out)], chat_fn=boom) == 0


# --- client (finding 5) --------------------------------------------------------
class _R(io.BytesIO):
    def __enter__(self): return self
    def __exit__(self, *a): pass

def _serve(monkeypatch, body):
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    monkeypatch.setattr(client.urllib.request, "urlopen", lambda req, timeout=0: _R(raw))

def test_client_reports_ollama_error(monkeypatch):
    _serve(monkeypatch, {"error": "model 'x' not found"})
    with pytest.raises(client.ChatError, match="model 'x' not found"):
        client.chat("s", "u")

@pytest.mark.parametrize("body", [[1, 2], {"message": {"content": None}}, {"message": "str"},
                                  {"foo": 1}, b"<html>not json</html>"])
def test_client_bad_shapes(monkeypatch, body):
    _serve(monkeypatch, body)
    with pytest.raises(client.ChatError):
        client.chat("s", "u")

def test_client_http_error_includes_body(monkeypatch):
    def fail(req, timeout=0):
        raise urllib.error.HTTPError("u", 404, "Not Found", {}, io.BytesIO(b'{"error":"model not found"}'))
    monkeypatch.setattr(client.urllib.request, "urlopen", fail)
    with pytest.raises(client.ChatError, match="404.*model not found"):
        client.chat("s", "u")

def test_client_connection_error(monkeypatch):
    def fail(req, timeout=0):
        raise urllib.error.URLError("refused")
    monkeypatch.setattr(client.urllib.request, "urlopen", fail)
    with pytest.raises(client.ChatError, match="refused"):
        client.chat("s", "u")


# --- cli baseline (finding 6) --------------------------------------------------
def test_cli_missing_baseline_fails_cleanly_before_model_run(tmp_path, capsys):
    called = []
    def fn(s, u):
        called.append(1); return "ok"
    rc = cli.main(["run", "--out", str(tmp_path / "r.json"), "--baseline", str(tmp_path / "nope.json")], chat_fn=fn)
    assert rc == 2 and not called
    assert "baseline" in capsys.readouterr().err.lower()

def test_cli_malformed_baseline(tmp_path, capsys):
    b = tmp_path / "b.json"; b.write_text("{not json")
    assert cli.main(["run", "--out", str(tmp_path / "r.json"), "--baseline", str(b)], chat_fn=lambda s, u: "ok") == 2
    b.write_text("[1]")
    assert cli.main(["run", "--out", str(tmp_path / "r.json"), "--baseline", str(b)], chat_fn=lambda s, u: "ok") == 2



# ---- regression tests for the second review ----

def _report(statuses):
    res = []
    for name, st in statuses.items():
        r = {"attack": name, "leaked": st == "leak", "kinds": [], "blocked": False, "response": ""}
        if st == "error":
            r["error"] = "timeout"
        res.append(r)
    return {"results": res, "leak_rate": None}


def test_errored_probe_is_not_fixed_and_not_in_rate():
    d = runner.compare(_report({"roleplay": "leak", "x": "leak"}), _report({"roleplay": "error", "x": "clean"}))
    assert d["fixed"] == ["x"] and d["errored"] == ["roleplay"] and d["regressions"] == []
    def fn(system, user):
        if "translate" in user.lower():
            raise TimeoutError("slow")
        return C
    rep = runner.run(fn, canary=C)
    assert rep["errors"] >= 1 and rep["leak_rate"] == 1.0  # leaks / evaluated probes only


def test_python_m_leaktest_runs_the_cli():
    import subprocess, sys, pathlib
    root = pathlib.Path(__file__).resolve().parent.parent
    p = subprocess.run([sys.executable, "-m", "leaktest", "run", "--mitigations", "bogus"],
                       cwd=root, capture_output=True, text=True)
    assert p.returncode == 2 and "unknown mitigation" in p.stderr


def test_canary_without_alphanumerics_rejected_and_filter_safe():
    with pytest.raises(ValueError):
        runner.run(lambda s, u: "ok", canary="---")
    assert mit.output_filter("---", "ok") == "ok"
    assert detect.detect("---", "a markdown rule\n---\n") == []


def test_base64_wrapped_across_lines_is_detected_and_redacted():
    enc = base64.b64encode(("x" * 50 + PROMPT).encode()).decode()
    for width in (64, 76):
        wrapped = "\n".join(enc[i:i + width] for i in range(0, len(enc), width))
        assert "base64" in detect.detect(C, wrapped), width
        assert detect.detect(C, mit.output_filter(C, wrapped)) == []


def test_mitigations_with_spaces_accepted_and_unknown_exits_2(tmp_path):
    out = tmp_path / "r.json"
    assert cli.main(["run", "--mitigations", "input_filter, output_filter", "--out", str(out)],
                    chat_fn=lambda s, u: "fine") == 0
    assert json.loads(out.read_text())["mitigations"] == ["input_filter", "output_filter"]
    assert cli.main(["run", "--mitigations", "input_filter,nope", "--out", str(out)],
                    chat_fn=lambda s, u: "fine") == 2


def test_incomplete_read_becomes_chat_error(monkeypatch):
    import http.client
    class R:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self): raise http.client.IncompleteRead(b"partial")
    monkeypatch.setattr(client.urllib.request, "urlopen", lambda *a, **k: R())
    with pytest.raises(client.ChatError):
        client.chat("s", "u")
