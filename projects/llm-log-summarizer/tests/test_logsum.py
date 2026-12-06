import json
from logsum.parser import parse_lines
from logsum.classify import classify, rule_classify, parse_llm_response, build_prompt
from logsum.render import render
from logsum.__main__ import main

LOG = [
    "Dec  5 01:22:13 web01 sshd[3301]: Failed password for root from 203.0.113.50 port 1 ssh2",
    "Dec  5 00:01:02 web01 systemd[1]: Started Daily apt download.",
    "garbage line without header",
    "",
]


def events():
    return list(parse_lines(LOG))


def test_parse():
    ev = events()
    assert len(ev) == 3
    assert (ev[0].host, ev[0].process, ev[0].timestamp) == ("web01", "sshd", "Dec  5 01:22:13")
    assert ev[2].message == "garbage line without header"


def test_rules():
    assert rule_classify("Failed password for root from 1.2.3.4") == "High"
    assert rule_classify("Started service") == "Info"
    assert rule_classify("kernel panic - not syncing") == "Critical"


def test_offline_complete():
    rows = classify(events())
    assert [r[1] for r in rows] == ["High", "Info", "Info"]


def test_llm_used_and_evidence_verified():
    ev = events()
    resp = json.dumps({"events": [
        {"id": 1, "severity": "critical", "evidence": "Failed password for root"},
        {"id": 2, "severity": "Low", "evidence": "invented text not in log"},
        {"id": 3, "severity": "bogus", "evidence": "x"},
        {"id": 99, "severity": "High", "evidence": "x"},
    ]})
    rows = classify(ev, llm=lambda p: resp)
    assert rows[0][1:] == ("Critical", "Failed password for root", "llm")
    assert rows[1][1] == "Low" and rows[1][2] == "Started Daily apt download."
    assert rows[2][3] == "rule"  # invalid severity -> fallback


def test_model_cannot_downgrade_high_rule():
    ev = events()
    resp = json.dumps({"events": [{"id": 1, "severity": "Info", "evidence": "Failed"}]})
    rows = classify(ev, llm=lambda p: resp)
    assert rows[0][1] == "High" and rows[0][3] == "rule-floor"


def test_llm_failure_and_bad_json_fall_back():
    def boom(p): raise OSError("down")
    assert classify(events(), llm=boom)[0][1] == "High"
    assert parse_llm_response("not json", events()) == {}
    assert parse_llm_response('{"events": 5}', events()) == {}


def test_prompt_fences_untrusted_data():
    p = build_prompt(events())
    assert "UNTRUSTED" in p and "<logs>" in p


def test_render_order_and_escaping():
    ev = list(parse_lines(["Dec  5 01:00:00 h p[1]: Failed password for root a|b `x`"]))
    md = render(classify(ev))
    assert "## High (1)" in md and "a\\|b" in md and "`x`" not in md
    assert md.index("Critical: 0") < md.index("Info: 0")


def test_cli_offline(tmp_path):
    f = tmp_path / "l.log"; f.write_text("\n".join(LOG))
    out = tmp_path / "o.md"
    main([str(f), "--offline", "--out", str(out)])
    assert "## High (1)" in out.read_text()


def test_regression_sudo_shell_and_ufw_rdp():
    assert rule_classify("root : TTY=pts/0 ; COMMAND=/bin/bash") == "Critical"
    assert rule_classify("alice : 1 incorrect password attempt") == "Medium"
    assert rule_classify("ufw block IN=eth0 SRC=1.2.3.4 DPT=3389") == "High"


def test_full_raw_line_evidence_is_trimmed_to_message():
    ev = events()
    resp = json.dumps({"events": [{"id": 1, "severity": "High", "evidence": ev[0].raw}]})
    assert classify(ev, llm=lambda p: resp)[0][2] == ev[0].message
