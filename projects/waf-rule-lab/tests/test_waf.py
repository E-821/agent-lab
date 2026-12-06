import pathlib, pytest
from waf.engine import WAF, Request, parse_rules
from waf.corpus import ATTACKS, BENIGN, EVASIONS
from waf.evaluate import run_offline, summarize, run_live

RULES = pathlib.Path(__file__).resolve().parents[1] / "rules" / "mini-waf.conf"

@pytest.fixture(scope="module")
def waf():
    return WAF.from_file(RULES)

def test_rules_parse_and_ids_unique(waf):
    assert len(waf.rules) >= 12

@pytest.mark.parametrize("cat,uri", ATTACKS)
def test_attack_blocked(waf, cat, uri):
    d = waf.inspect(Request(uri=uri))
    assert d.blocked and d.status == 403

@pytest.mark.parametrize("uri", BENIGN)
def test_benign_allowed(waf, uri):
    assert not waf.inspect(Request(uri=uri)).blocked

@pytest.mark.parametrize("cat,uri", EVASIONS)
def test_documented_evasions_still_bypass(waf, cat, uri):
    # If this fails, a rule improved: move the probe into ATTACKS and update the README.
    assert not waf.inspect(Request(uri=uri)).blocked

def test_summary_numbers(waf):
    s = summarize(run_offline(waf))
    assert s["detection_rate"] == 1.0 and s["false_positives"] == 0

def test_low_score_alone_does_not_block(waf):
    d = waf.inspect(Request(uri="/?q=hello+--+world"))
    assert d.score == 3 and not d.blocked

def test_scores_accumulate(waf):
    d = waf.inspect(Request(uri="/?ip=1;cat+/etc/passwd"))
    assert d.score >= 10

def test_post_body_inspected(waf):
    r = Request("POST", "/login.php", {"Content-Type": "application/x-www-form-urlencoded"},
                "user=admin'+OR+'1'='1&pw=x")
    assert waf.inspect(r).blocked

def test_body_ignored_without_form_content_type(waf):
    r = Request("POST", "/x", {"Content-Type": "application/json"}, "' OR 1=1")
    assert not waf.inspect(r).blocked

def test_cookie_inspected(waf):
    r = Request(uri="/", headers={"Cookie": "sid=1' UNION SELECT 1,2-- -"})
    assert waf.inspect(r).blocked

def test_scanner_user_agent(waf):
    assert waf.inspect(Request(uri="/", headers={"User-Agent": "sqlmap/1.7"})).blocked
    assert not waf.inspect(Request(uri="/", headers={"User-Agent": "Mozilla/5.0"})).blocked

def test_threshold_is_configurable():
    text = RULES.read_text().replace("tx.block_threshold=5", "tx.block_threshold=11")
    w = WAF(parse_rules(text))
    assert not w.inspect(Request(uri="/?id=1'+OR+'1'='1")).blocked

def test_bad_rules_rejected():
    with pytest.raises(ValueError):
        parse_rules('SecRule ARGS "@pm a b" "id:1,phase:2,pass"')
    with pytest.raises(ValueError):
        parse_rules('SecRule ARGS "@rx a" "id:1,t:nope,pass"')
    with pytest.raises(ValueError):
        WAF(parse_rules('SecAction "id:1,pass"\nSecAction "id:1,pass"'))

def test_live_mode_refuses_foreign_hosts():
    with pytest.raises(SystemExit):
        run_live("http://example.com")
