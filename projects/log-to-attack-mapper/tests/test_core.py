import csv, json
from attackmap.core import *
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
