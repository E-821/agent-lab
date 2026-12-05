import json
from dnstunnel.detector import Thresholds, shannon, split_name, analyze, detect, main
from dnstunnel.generate import generate, write_csv


def test_shannon():
    assert shannon("") == 0
    assert shannon("aaaa") == 0
    assert abs(shannon("abcd") - 2) < 1e-9


def test_split():
    assert split_name("a.b.example.com.") == (["a", "b"], "example.com")
    assert split_name("example.com") == ([], "example.com")


def test_benign_not_flagged():
    m, r, _ = analyze("www.example.com", Thresholds())
    assert r == []


def test_long_and_many_labels():
    _, r, _ = analyze("a.b.c.d.e.f.example.com", Thresholds())
    assert r == ["many_subdomains"]
    _, r, _ = analyze("x" * 70 + ".example.com", Thresholds())
    assert "long_query" in r


def test_threshold_configurable():
    _, r, _ = analyze("a.b.example.com", Thresholds(subdomains=1))
    assert "many_subdomains" in r


def test_synthetic_detection_quality():
    rows = generate(200, 20, seed=7)
    flagged, _ = detect(rows)
    got = {(f["timestamp"]) for f in flagged}
    mal = {r["timestamp"] for r in rows if r["label"] == 1}
    assert mal <= got              # full recall
    assert len(got - mal) == 0     # no false positives


def test_generator_deterministic():
    assert generate(5, 5, 3) == generate(5, 5, 3)


def test_cli(tmp_path, capsys):
    p = tmp_path / "s.csv"; o = tmp_path / "o.json"
    write_csv(p, generate(30, 5))
    assert main([str(p), "--out", str(o)]) == 0
    assert len(json.loads(o.read_text())) == 5
    assert "flagged" in capsys.readouterr().out
