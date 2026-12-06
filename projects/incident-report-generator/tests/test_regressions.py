"""Regression tests for independent-review findings."""
import io, json, pathlib, urllib.error
import pytest
from increport import core
from increport.core import *
from increport.compare import compare
from increport.__main__ import main

D = pathlib.Path(__file__).resolve().parent.parent / "data"
GOOD = {"severity": "high", "executive_summary": "s", "root_cause": "r", "impact": "i", "remediation": ["a"]}


def acc(path, ua="Mozilla/5.0", method="GET"):
    return f'10.0.0.5 - - [05/Dec/2026:03:00:00 +0000] "{method} {path} HTTP/1.1" 200 5 "-" "{ua}"'


@pytest.mark.parametrize("path,prefix", [
    ("/x?id=1%20OR%201=1", "SQL injection"),
    ("/x?id=1%27%20UNION/**/SELECT%201", "SQL injection: UNION"),
    ("/x?id=1%2527", "SQL injection"),
    ("/x?f=..%252f..%252fetc/passwd", "Path traversal"),
    ("/x?q=<svg/onclick=alert(1)>", "XSS"),
    ("/x?name=a%27", "SQL injection"),
])
def test_evasions_detected(path, prefix):
    f = extract_facts([acc(path)])
    assert any(t.startswith(prefix) for t in f.tags), f.tags
    assert f.attackers == ["10.0.0.5"]


@pytest.mark.parametrize("method", ["M-SEARCH", "get"])
def test_odd_method_still_scanned(method):
    f = extract_facts([acc("/x?id=1%27%20UNION%20SELECT%201", method=method)])
    assert "SQL injection: UNION SELECT" in f.tags and f.attackers == ["10.0.0.5"]


def test_benign_offline_report_does_not_claim_attack():
    md, _ = generate([acc("/index.html")] * 3, offline=True)
    low = md.lower()
    assert "**severity:** low" in low
    assert "attack against" not in low and "may have been read" not in low and "executed" not in low


def test_scanner_ua_not_matched_in_path():
    f = extract_facts([acc("/docs/nikto-guide.html")])
    assert f.attackers == [] and f.tags == []
    assert extract_facts([acc("/", ua="nikto/2.5")]).attackers == ["10.0.0.5"]


class _Resp(io.BytesIO):
    def __enter__(self): return self
    def __exit__(self, *a): pass


def test_ollama_error_body_surfaced(monkeypatch):
    msg = json.dumps({"error": "model 'x' not found"})
    monkeypatch.setattr(core.urllib.request, "urlopen", lambda *a, **k: _Resp(msg.encode()))
    with pytest.raises(RuntimeError, match="model 'x' not found"):
        ollama_generate("p")
    def http404(*a, **k):
        raise urllib.error.HTTPError("u", 404, "Not Found", {}, io.BytesIO(msg.encode()))
    monkeypatch.setattr(core.urllib.request, "urlopen", http404)
    with pytest.raises(RuntimeError, match="model 'x' not found"):
        ollama_generate("p")


def test_invalid_severity_is_reported_not_silent():
    with pytest.raises(ValueError, match="severity"):
        parse_response(json.dumps({**GOOD, "severity": "catastrophic"}))
    md, note = generate(["1"], llm=lambda p: json.dumps({**GOOD, "severity": "catastrophic"}))
    assert "severity" in note


def test_model_severity_floored_by_facts():
    line = acc("/x?id=1%27%20UNION%20SELECT%201")
    md, note = generate([line], llm=lambda p: json.dumps({**GOOD, "severity": "low"}))
    assert "**Severity:** HIGH" in md and "severity" in note


def test_compare_ip_not_substring():
    c = compare("ips 11.1.1.10 SQL injection", "ip 1.1.1.1 SQL injection")
    assert c["fact_coverage"] < 1.0 and "1.1.1.1" in c["missing_facts"]
    assert compare("ip 1.1.1.1.", "ip 1.1.1.1")["missing_facts"] == []


def test_cli_write_and_reference_errors(tmp_path, capsys):
    log = str(D / "dvwa_sqli.log")
    assert main([log, "--offline", "--out", str(tmp_path / "no" / "x.md")]) == 2
    capsys.readouterr()
    assert main([log, "--offline", "--reference", str(tmp_path / "missing")]) == 2
    cap = capsys.readouterr()
    assert "# Incident Report" not in cap.out and "error" in cap.err
