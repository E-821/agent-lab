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

def test_json_body_inspected(waf):
    # Replaces test_body_ignored_without_form_content_type, which asserted the defect
    # (non-form bodies bypassed every rule).
    r = Request("POST", "/x", {"Content-Type": "application/json"}, '{"q":"1 union select 1,2"}')
    assert waf.inspect(r).blocked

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


# ---- regression tests for reviewer findings ----
import json
from waf.evaluate import run_live  # noqa: F811
import waf.evaluate as ev


def _blocked(waf, uri, headers=None, method="GET", body=""):
    return waf.inspect(Request(method, uri, headers or {}, body)).blocked


def test_raw_hash_does_not_hide_query(waf):
    assert _blocked(waf, "/?id=1#&q=1 union select password from users")


def test_json_nested_and_escaped_body(waf):
    h = {"Content-Type": "application/json; charset=utf-8"}
    assert _blocked(waf, "/", h, "POST", json.dumps({"a": {"b": ["x", "<script>alert(1)</script>"]}}))
    assert _blocked(waf, "/", h, "POST", '{"a":"\u003cscript\u003ealert(1)\u003c/script\u003e"}')
    assert not _blocked(waf, "/", h, "POST", '{"name":"Alice","city":"Paris"}')


def test_multipart_and_unknown_body_inspected(waf):
    b = ("--XX\r\nContent-Disposition: form-data; name=\"c\"\r\n\r\n<script>alert(1)</script>\r\n--XX--\r\n")
    assert _blocked(waf, "/", {"Content-Type": "multipart/form-data; boundary=XX"}, "POST", b)
    assert _blocked(waf, "/", {"Content-Type": "text/plain"}, "POST", "1' or 1=1 -- ")
    assert _blocked(waf, "/", {}, "POST", "1' or 1=1 -- ")
    assert not _blocked(waf, "/", {"Content-Type": "text/plain"}, "POST", "hello world")


def test_missing_threshold_does_not_block_everything():
    text = "\n".join(l for l in RULES.read_text().splitlines() if "id:900," not in l)
    d = WAF(parse_rules(text)).inspect(Request(uri="/"))
    assert not d.blocked and d.status == 200


@pytest.mark.parametrize("q", ["1%0a cat x", "1%0d%0acat x", ";/bin/cat x", "|python3 -c x", ";/usr/bin/id",
                               "x;perl -e 1"])
def test_cmdi_variants(waf, q):
    assert _blocked(waf, "/?q=" + q)


@pytest.mark.parametrize("uri,headers", [
    ("/?<script>alert(1)</script>=1", {}),
    ("/", {"Referer": "<script>alert(1)</script>"}),
    ("/search/' or 1=1 -- ", {}),
    ("/", {"X-Forwarded-For": "1' or 1=1 -- "}),
])
def test_other_inspection_points(waf, uri, headers):
    assert _blocked(waf, uri, headers)


def test_benign_headers_and_names_pass(waf):
    h = {"Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8", "Accept-Language": "en-US,en;q=0.5",
         "User-Agent": "Mozilla/5.0 (X11; Linux x86_64)", "Referer": "http://localhost/search?q=cats"}
    assert not _blocked(waf, "/search/results?page=2&sort_by=name", h)


def test_long_padding_xss_handler(waf):
    assert _blocked(waf, "/?q=<img+" + "a" * 90 + "+onerror=1>")
    assert _blocked(waf, "/?q=<img+src=x+" + "a=b+" * 100 + "onerror=1>")


def test_xss_regex_is_linear_on_adversarial_input(waf):
    import time
    t = time.time()
    waf.inspect(Request(uri="/?q=" + "%3C" * 20000))
    assert time.time() - t < 2


@pytest.mark.parametrize("act", ["chain", "skip:1", "skipAfter:X", "ctl:ruleEngine=Off", "allow"])
def test_unsupported_actions_rejected(act):
    with pytest.raises(ValueError):
        parse_rules(f'SecRule ARGS "@contains a" "id:5,{act},deny"')


# ---- live mode ----
class _Resp:
    def __init__(self, status, headers=None):
        self.status = status; self.headers = headers or {}


def _fake_opener(behaviour):
    class O:
        def open(self, req, timeout=None):
            return behaviour(req.full_url)
    return lambda *a, **k: O()


def test_live_connection_refused_is_clean_error(monkeypatch):
    import urllib.error
    def boom(url): raise urllib.error.URLError(ConnectionRefusedError())
    monkeypatch.setattr(ev.urllib.request, "build_opener", _fake_opener(boom))
    with pytest.raises(SystemExit) as e:
        run_live("http://localhost:9")
    assert "reach" in str(e.value).lower() or "error" in str(e.value).lower()


def test_live_5xx_and_backend_403_not_counted_as_waf_block(monkeypatch):
    import urllib.error
    def resp(url):
        if "union" in url.lower():
            raise urllib.error.HTTPError(url, 403, "x", {"X-WAF-Block": "1"}, None)
        if "q=2" in url:
            raise urllib.error.HTTPError(url, 403, "backend", {}, None)
        if "q=3" in url:
            raise urllib.error.HTTPError(url, 502, "bad gw", {}, None)
        return _Resp(200)
    monkeypatch.setattr(ev.urllib.request, "build_opener", _fake_opener(resp))
    monkeypatch.setattr(ev, "ATTACKS", [("sqli", "/?q=1 union select 1")])
    monkeypatch.setattr(ev, "BENIGN", ["/?q=2", "/?q=3", "/?q=4"])
    errors = []
    res = ev.run_live("http://localhost:8080", errors=errors)
    by = {r[2]: r[3] for r in res}
    assert by["/?q=1 union select 1"] is True
    assert by["/?q=2"] is False          # backend 403 without WAF marker
    assert "/?q=3" not in by             # 5xx is inconclusive, not "allowed"
    assert any("/?q=3" in str(e) for e in errors)
