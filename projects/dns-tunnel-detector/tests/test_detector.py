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


# --- regression tests for review findings ---
import pytest
from dnstunnel.detector import read_csv

TUNNEL = "ieqh746yng7by3a4rogubbbayn3bo47owoo5sb2glshv3mts7zc6pz2.com"


def test_single_label_under_tld_is_evaluated():
    m, r, base = analyze(TUNNEL, Thresholds())
    assert m["entropy"] > 3.5 and "high_entropy" in r


def test_short_benign_two_label_names_still_clean():
    for n in ("example.com", "github.com", "localhost"):
        assert analyze(n, Thresholds())[1] == []


def test_bom_header_is_read(tmp_path):
    p = tmp_path / "b.csv"
    p.write_bytes(b"\xef\xbb\xbfqname\n" + (TUNNEL + "\n").encode())
    assert len(detect(read_csv(p))[0]) == 1


def test_missing_qname_column_errors(tmp_path, capsys):
    p = tmp_path / "f.csv"; p.write_text("foo\nbar.com\n")
    with pytest.raises(ValueError):
        read_csv(p)
    assert main([str(p)]) == 2


def test_missing_file_clean_error(tmp_path, capsys):
    assert main([str(tmp_path / "nope.csv")]) == 2
    assert "error" in capsys.readouterr().err


def test_flag_rate_ignores_blank_rows(tmp_path, capsys):
    p = tmp_path / "r.csv"
    # whitespace-only qnames are blank rows that must not count as queries
    p.write_text("qname,client\n" + TUNNEL + ",a\n" + " ,a\n" * 50)
    main([str(p), "--out", str(tmp_path / "o.json")])
    out = capsys.readouterr().out
    assert "queries" in out and "100.0%" in out


def test_min_entropy_len_cli(tmp_path):
    p = tmp_path / "h.csv"; o = tmp_path / "o.json"
    p.write_text("qname\na3f9c1e07b2d54f.evil.com\n")
    main([str(p), "--out", str(o)])
    assert json.loads(o.read_text()) == []
    main([str(p), "--out", str(o), "--min-entropy-len", "10"])
    assert len(json.loads(o.read_text())) == 1


# --- regression tests for the second review ---
import random, string


def _payload(n, seed=1):
    rnd = random.Random(seed)
    return "".join(rnd.choice(string.ascii_lowercase + "234567") for _ in range(n))


def test_long_ordinary_domains_not_flagged():
    for n in ("cloudflareinsights.com", "desktop-7f3k2q9xbn", "www.cloudflareinsights.com",
              "thisisaverylongcompanyname.com", "login.microsoftonline.com"):
        assert analyze(n, Thresholds())[1] == [], n


def test_extra_short_label_does_not_hide_domain_payload():
    p = _payload(40)
    assert analyze(f"{p}.com", Thresholds())[1] == ["high_entropy"]
    assert analyze(f"x.{p}.com", Thresholds())[1] == ["high_entropy"]


def test_random_domain_hits_grouped_per_tld():
    rows = [{"qname": f"{_payload(55, s)}.com"} for s in range(20)]
    flagged, per_domain = detect(rows)
    assert len(flagged) == 20 and per_domain == {"*.com": 20}


def test_unwritable_out_exits_2(tmp_path):
    p = tmp_path / "s.csv"; write_csv(p, generate(5, 1))
    assert main([str(p), "--out", str(tmp_path / "missing" / "o.json")]) == 2


def test_malformed_csv_exits_2(tmp_path):
    p = tmp_path / "big.csv"
    p.write_text("qname\n" + '"' + "a" * 200000 + '"\n')
    assert main([str(p)]) == 2


def test_duplicate_normalised_headers_rejected(tmp_path):
    p = tmp_path / "d.csv"; p.write_text("QName,qname\nevil.com,\n")
    with pytest.raises(ValueError):
        read_csv(p)


def test_flag_rate_na_row_aligned():
    from dnstunnel.detector import summary_table
    assert f"{'flag rate':<20}  n/a" in summary_table(0, [], {})
