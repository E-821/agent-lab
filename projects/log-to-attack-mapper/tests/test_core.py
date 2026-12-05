import csv, json
from attackmap.core import *
from attackmap.core import _csv_safe
from attackmap.offline import offline_llm
from attackmap.__main__ import main

CAT = load_catalog()


def fake(resp):
    return lambda prompt: resp if isinstance(resp, str) else json.dumps(resp)


def test_catalog_ids_valid():
    assert all(ID_RE.match(i) for i in CAT) and len(CAT) >= 25


def test_prompt_contains_catalog_and_fences_event():
    p = build_prompt("hello", CAT)
    assert "T1110.001" in p and "<event>\nhello\n</event>" in p and "untrusted" in p


def test_valid_mapping_sorted_and_clamped():
    r = map_event("x", CAT, fake({"mappings": [
        {"id": "t1078", "confidence": 0.2, "reason": "a"},
        {"id": "T1110.001", "confidence": 7, "reason": "b"}]}))
    assert [m.technique_id for m in r.mappings] == ["T1110.001", "T1078"]
    assert r.mappings[0].confidence == 1.0


def test_hallucinated_id_rejected():
    r = map_event("x", CAT, fake({"mappings": [{"id": "T9999", "confidence": .9}]}))
    assert r.unmapped and r.rejected == ["T9999"]


def test_duplicates_and_bad_confidence():
    r = map_event("x", CAT, fake({"mappings": [
        {"id": "T1078", "confidence": "high"}, {"id": "T1078", "confidence": .9}]}))
    assert len(r.mappings) == 1 and r.mappings[0].confidence == 0.0


def test_json_wrapped_in_prose():
    r = map_event("x", CAT, fake('Sure! {"mappings":[{"id":"T1078","confidence":0.5}]} done'))
    assert r.mappings[0].technique_id == "T1078"


def test_garbage_output_becomes_error_not_crash():
    r = map_event("x", CAT, fake("no json"))
    assert r.error and r.unmapped
    r = map_event("x", CAT, fake('{"mappings": 5}'))
    assert r.error


def test_llm_exception_captured():
    def boom(p): raise TimeoutError("down")
    assert "TimeoutError" in map_event("x", CAT, boom).error


def test_csv_formula_injection_and_unmapped(tmp_path):
    rs = [map_event("=HYPERLINK(1)", CAT, fake({"mappings": [{"id": "T1078", "confidence": .5}]})),
          map_event("benign", CAT, fake({"mappings": []}))]
    out = tmp_path / "o.csv"; write_csv(rs, out)
    rows = list(csv.DictReader(open(out)))
    assert rows[0]["event"].startswith("'=") and rows[1]["status"] == "unmapped"


def test_min_conf_filter(tmp_path):
    r = map_event("e", CAT, fake({"mappings": [{"id": "T1078", "confidence": .2}]}))
    out = tmp_path / "o.csv"; write_csv([r], out, min_conf=.5)
    assert list(csv.DictReader(open(out)))[0]["status"] == "unmapped"


def test_ollama_call_mocked(monkeypatch):
    import io, urllib.request
    seen = {}
    def fake_open(req, timeout):
        seen["url"] = req.full_url; seen["body"] = json.loads(req.data)
        return io.BytesIO(json.dumps({"response": "{}"}).encode())
    monkeypatch.setattr(urllib.request, "urlopen", fake_open)
    assert ollama_chat("p", url="http://ollama.internal:11434/", model="m") == "{}"
    assert seen["url"].endswith("/api/generate") and seen["body"]["options"]["temperature"] == 0


def test_offline_cli_end_to_end(tmp_path, capsys):
    out = tmp_path / "m.csv"
    assert main(["data/sample_logs.txt", "--out", str(out), "--offline"]) == 0
    text = capsys.readouterr().out
    assert "unmapped" in text and out.exists()
    rows = list(csv.DictReader(open(out)))
    assert any(r["technique_id"] == "T1070.003" for r in rows)
    assert any(r["status"] == "unmapped" for r in rows)


def test_offline_rule_respects_prompt_fence():
    assert json.loads(offline_llm(build_prompt("Failed password for x", CAT)))["mappings"]


# ---- regression tests for reviewer findings ----
import pytest


@pytest.mark.parametrize("c", ["NaN", "nan", float("nan"), "inf", "-inf"])
def test_nonfinite_confidence_is_zero(c):
    resp = '{"mappings":[{"id":"T1078","confidence":%s}]}' % (json.dumps(c) if isinstance(c, str) else "NaN")
    r = map_event("x", CAT, fake(resp))
    assert r.mappings[0].confidence == 0.0


def test_csv_empty_cells_stay_empty(tmp_path):
    r = map_event("benign", CAT, fake({"mappings": []}))
    out = tmp_path / "o.csv"; write_csv([r], out)
    assert list(csv.DictReader(open(out)))[0]["reason"] == ""
    assert _csv_safe("") == ""


def test_cli_summary_respects_min_conf(tmp_path, capsys):
    out = tmp_path / "m.csv"
    main(["data/sample_logs.txt", "--out", str(out), "--offline", "--min-conf", "0.5"])
    text = capsys.readouterr().out
    rows = list(csv.DictReader(open(out)))
    unm = sum(r["status"] == "unmapped" for r in rows)
    mapped = len({r["event"] for r in rows if r["status"] == "mapped"})
    total = mapped + unm
    assert f"{mapped}/{total} events mapped; {unm} unmapped" in text


def test_summary_counts_errors_separately():
    rs = [map_event("a", CAT, fake({"mappings": [{"id": "T1078", "confidence": .2}]})),
          map_event("b", CAT, fake("no json")),
          map_event("c", CAT, fake({"mappings": []}))]
    assert summarize(rs, 0.5) == {"total": 3, "mapped": 0, "unmapped": 2, "errors": 1}
    assert summarize(rs, 0.0) == {"total": 3, "mapped": 1, "unmapped": 1, "errors": 1}


def test_trailing_braces_in_prose_ok():
    r = map_event("x", CAT, fake('{"mappings":[{"id":"T1078","confidence":0.5}]} and {see above}'))
    assert not r.error and r.mappings[0].technique_id == "T1078"


@pytest.mark.parametrize("resp", ['{"id":"T1078","confidence":1}', '[1,2]', '{"foo": 1}'])
def test_wrong_shape_is_error_not_benign(resp):
    r = map_event("x", CAT, fake(resp))
    assert r.error


def test_load_logs_keeps_hash_lines_and_splits_on_newline_only(tmp_path):
    p = tmp_path / "l.txt"
    p.write_bytes(b"# Failed password for root\na\x0cb Failed password\n\n\xff bad bytes\r\n")
    logs = load_logs(p)
    assert len(logs) == 3 and logs[0].startswith("# Failed") and "\x0c" in logs[1]
