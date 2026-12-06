import json, pathlib
import pytest
from increport.core import *
from increport.compare import compare
from increport.__main__ import main

D = pathlib.Path(__file__).resolve().parent.parent / "data"
LOGS = load_logs(D / "dvwa_sqli.log")

GOOD = {"severity": "High", "executive_summary": "s", "root_cause": "r", "impact": "i", "remediation": ["a", "b"]}

def test_facts():
    f = extract_facts(LOGS)
    assert f.attackers == ["172.18.0.1"]
    assert "SQL injection: UNION SELECT" in f.tags and "SQL injection: time-based (SLEEP)" in f.tags
    assert "web: /dvwa/vulnerabilities/sqli/" in f.hosts and "service: dvwa mysql" in f.hosts

def test_benign_not_flagged():
    f = extract_facts([l for l in LOGS[:3]])
    assert f.attackers == [] and f.tags == []

def test_xss_detected():
    line = '10.0.0.5 - - [05/Dec/2026:03:00:00 +0000] "GET /dvwa/x/?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 200 5 "-" "curl"'
    assert any(t.startswith("XSS") for t in extract_facts([line]).tags)

def test_prompt_fence_nonce_and_data_declaration():
    p1, p2 = build_prompt(LOGS, extract_facts(LOGS)), build_prompt(LOGS, extract_facts(LOGS))
    assert p1 != p2 and "untrusted DATA" in p1
    assert "<logs-abc>" in build_prompt(LOGS, extract_facts(LOGS), nonce="abc")

def test_parse_ok_and_severity_normalised():
    assert parse_response(json.dumps(GOOD))["severity"] == "high"
    with pytest.raises(ValueError, match="severity"):   # invalid severity is rejected, not coerced
        parse_response(json.dumps({**GOOD, "severity": "apocalyptic"}))

@pytest.mark.parametrize("bad", ["not json", "[]", json.dumps({**GOOD, "root_cause": ""}),
                                 json.dumps({**GOOD, "remediation": []})])
def test_parse_rejects(bad):
    with pytest.raises(ValueError):
        parse_response(bad)

def test_parse_caps_length():
    assert len(parse_response(json.dumps({**GOOD, "impact": "x" * 99999}))["impact"]) == MAX_TEXT

def test_llm_path_mocked():
    md, note = generate(LOGS, llm=lambda p: json.dumps(GOOD))
    assert "LLM" in md and not note and "## Remediation Steps" in md

def test_llm_failure_falls_back():
    def boom(p): raise OSError("down")
    md, note = generate(LOGS, llm=boom)
    assert "fallback" in note and "offline rules (LLM fallback)" in md

def test_llm_garbage_falls_back():
    md, note = generate(LOGS, llm=lambda p: "sure! here is a report")
    assert "fallback" in note

def test_injected_output_is_neutralised():
    evil = {**GOOD, "executive_summary": "<img src=x onerror=alert(1)> [click](http://evil) \x1b[31m"}
    md, _ = generate(LOGS, llm=lambda p: json.dumps(evil))
    assert "<img" not in md and "\x1b" not in md and "\\[click\\]" in md

def test_log_line_cannot_break_table():
    line = '1.2.3.4 - - [05/Dec/2026:03:00:00 +0000] "GET /a?id=1\'+UNION+SELECT+1|2 HTTP/1.1" 200 5 "-" "x"'
    md, _ = generate([line], offline=True)
    row = [l for l in md.splitlines() if "UNION" in l][0]
    assert row.count("|") - row.count("\\|") == 5

def test_compare_to_reference():
    md, _ = generate(LOGS, offline=True)
    c = compare(md, (D / "reference_report.md").read_text())
    assert c["section_coverage"] == 1.0 and c["fact_coverage"] >= 0.9

def test_cli(tmp_path, capsys):
    out = tmp_path / "r.md"
    assert main([str(D / "dvwa_sqli.log"), "--offline", "--out", str(out)]) == 0
    assert "## Timeline" in out.read_text()
    assert main([str(tmp_path / "nope")]) == 2
    (tmp_path / "e").write_text("")
    assert main([str(tmp_path / "e")]) == 2



# ---- regression tests for the second review ----
from increport import core as _c

_OK = '10.0.0.2 - - [05/Dec/2026:02:00:00 +0000] "GET /index.html HTTP/1.1" 200 10 "-" "Mozilla"'
_BAD = '10.0.0.9 - - [05/Dec/2026:02:10:00 +0000] "GET /dvwa/sqli?id=1%27+UNION+SELECT+1,2 HTTP/1.1" 200 10 "-" "x"'


def test_attack_lines_past_the_cap_reach_the_model():
    lines = [_OK] * 450 + [_BAD]
    p = _c.build_prompt(lines, _c.extract_facts(lines), nonce="n")
    assert _BAD in p and "of 451 log lines shown" in p and p.count(_OK) == _c.MAX_LINES - 1


def test_impact_is_worded_by_evidence():
    probe = _c.extract_facts(['10.0.0.9 - - [05/Dec/2026:02:10:00 +0000] "GET /../../etc/passwd HTTP/1.1" 404 1 "-" "nikto"'])
    assert "no evidence of successful exploitation" in _c.offline_narrative(probe)["impact"]
    attempt = _c.extract_facts([_BAD])
    n = _c.offline_narrative(attempt)
    assert "do not show whether they succeeded" in n["impact"] and n["root_cause"].startswith("Not confirmed")
    proven = _c.extract_facts([_BAD, "dvwa app[12]: query executed: SELECT * FROM users WHERE id='1' UNION SELECT 1"])
    assert "reached the database" in _c.offline_narrative(proven)["impact"]


def test_syslog_source_names():
    f = _c.extract_facts(["Dec  5 02:11:03 web01 mysqld[812]: ERROR 1064 (42000): You have an error in your SQL syntax",
                          "dvwa mysql[88]: [Warning] ERROR 1064 (42000): SQL syntax"])
    assert f.hosts == ["service: web01 mysqld", "service: dvwa mysql"]


def test_wrong_remediation_type_message():
    import json, pytest
    with pytest.raises(ValueError, match="list of strings"):
        _c.parse_response(json.dumps({"severity": "high", "executive_summary": "s", "root_cause": "r",
                                      "impact": "i", "remediation": 5}))
