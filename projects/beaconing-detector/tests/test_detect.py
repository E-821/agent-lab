import json
import random
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from beacon.detect import analyze, load_log, parse_ts
from beacon.synth import generate
from beacon.cli import main


def flows(rows):
    return {(r["src"], r["dst"]): r for r in analyze(rows)}


def test_perfect_period_flagged():
    rows = [(i * 60.0, "a", "b", "443", 1) for i in range(20)]
    r = analyze(rows)[0]
    assert r["flagged"] and r["period_s"] == 60 and r["cv"] == 0


def test_random_not_flagged():
    rnd = random.Random(1)
    t, rows = 0.0, []
    for _ in range(100):
        t += rnd.expovariate(1 / 30)
        rows.append((t, "a", "b", "443", 1))
    assert not analyze(rows)[0]["flagged"]


def test_too_few_events_ignored():
    assert analyze([(i * 60.0, "a", "b", "1", 0) for i in range(5)]) == []


def test_missed_checkins_still_flagged():
    rows = [(i * 30.0, "a", "b", "80", 0) for i in range(40) if i % 7 != 3]
    assert analyze(rows)[0]["flagged"]


def test_subsecond_chatter_not_flagged():
    # 50 connections within 5 s collapse into one check-in: the flow isn't even a candidate
    assert not any(r["flagged"] for r in analyze([(i * 0.1, "a", "b", "80", 0) for i in range(50)]))


def test_parse_ts_formats():
    assert parse_ts("1700000000") == 1700000000.0
    assert parse_ts("2023-11-14T22:13:20Z") == 1700000000.0


def test_malformed_rows_counted(tmp_path):
    p = tmp_path / "l.csv"
    p.write_text("ts,src,dst,dport\n1,a,b,80\nnotatime,a,b,80\n")
    rows, bad = load_log(str(p))
    assert len(rows) == 1 and bad == 1


def test_end_to_end_synthetic(tmp_path, capsys):
    log, out = tmp_path / "s.csv", tmp_path / "o.json"
    generate(str(log))
    main([str(log), "--json-out", str(out)])
    hosts = {(c["src"], c["dst"]) for c in json.load(open(out))}
    assert hosts == {("10.0.0.5", "203.0.113.9"), ("10.0.0.8", "198.51.100.4")}
    assert "BEACON" in capsys.readouterr().out


# --- regression tests for reviewer findings ---
import pytest


def _write(tmp_path, text):
    p = tmp_path / "log.csv"
    p.write_text(text)
    return str(p)


@pytest.mark.parametrize("bad", ["nan", "inf", "-inf", "NaN", "Infinity"])
def test_parse_ts_rejects_non_finite(bad):
    with pytest.raises(ValueError):
        parse_ts(bad)


def test_nan_row_does_not_blind_detector(tmp_path, monkeypatch):
    lines = ["ts,src,dst,dport,bytes"] + [f"{i*60},a,b,443,1" for i in range(20)] + ["nan,a,b,443,1"]
    monkeypatch.chdir(tmp_path)
    log = _write(tmp_path, "\n".join(lines) + "\n")
    rows, bad = load_log(log)
    assert bad == 1 and len(rows) == 20
    main([log, "--json-out", str(tmp_path / "o.json")])
    assert len(json.load(open(tmp_path / "o.json"))) == 1


def test_short_rows_counted_malformed(tmp_path):
    log = _write(tmp_path, "ts,src,dst,dport,bytes\n1,a\n2,a,b\n3,a,b,443,5\n")
    rows, bad = load_log(log)
    assert bad == 2 and len(rows) == 1 and rows[0][2] == "b"


@pytest.mark.parametrize("n", [-1, 0, 1])
def test_min_events_below_two_does_not_crash(n):
    rows = [(0.0, "a", "b", "443", 1)]
    assert analyze(rows, min_events=n) == []


def test_cli_min_events_one(tmp_path):
    log = _write(tmp_path, "ts,src,dst,dport\n1,a,b,443\n")
    main([log, "--min-events", "1", "--json-out", str(tmp_path / "o.json")])



# ---- regression tests for the second review ----
from beacon.cli import table


def _periodic(n, period=60.0, src="10.0.0.5", dst="203.0.113.9", port="443", start=1000.0, dup=False):
    rows = []
    for i in range(n):
        rows.append((start + i * period, src, dst, port, 100))
        if dup:
            rows.append((start + i * period + 0.2, src, dst, port, 100))
    return rows


def test_two_or_few_events_never_flagged():
    for n in (2, 3, 4):
        assert [r for r in analyze(_periodic(n), min_events=1) if r["flagged"]] == [], n
    assert analyze(_periodic(5), min_events=1)[0]["flagged"]


def test_bom_csv_loads(tmp_path):
    p = tmp_path / "b.csv"
    p.write_bytes(b"\xef\xbb\xbfts,src,dst,dport\n1,a,b,443\n")
    rows, bad = load_log(str(p))
    assert len(rows) == 1 and bad == 0


def test_wrong_header_is_an_error_not_zero_beacons(tmp_path):
    log = _write(tmp_path, "time,src,dst,port\n1,a,b,443\n")
    with pytest.raises(ValueError):
        load_log(log)
    assert main([log, "--json-out", str(tmp_path / "o.json")]) == 2


def test_float_bytes_keep_the_row(tmp_path):
    log = _write(tmp_path, "ts,src,dst,dport,bytes\n1,a,b,443,312.0\n2,a,b,443,1e3\n3,a,b,443,x\n")
    rows, bad = load_log(log)
    assert bad == 0 and [r[4] for r in rows] == [312, 1000, 0]


def test_multiple_connections_per_checkin_still_detected():
    r = analyze(_periodic(20, dup=True))
    assert r[0]["flagged"] and r[0]["checkins"] == 20 and r[0]["events"] == 40


def test_max_mad_ratio_cli_option(tmp_path):
    # MAD-only beacon: regular with a few long gaps (missed check-ins) -> high CV, low MAD
    rnd = random.Random(7)
    ts = [i * 30.0 + rnd.uniform(-2, 2) for i in range(30)] + [30 * 29 + 600 + i * 30.0 + rnd.uniform(-2, 2) for i in range(10)]
    log = _write(tmp_path, "ts,src,dst,dport\n" + "".join(f"{t},a,b,443\n" for t in ts))
    out = tmp_path / "o.json"
    main([log, "--max-cv", "0.01", "--json-out", str(out)])
    assert len(json.loads(out.read_text())) == 1
    main([log, "--max-cv", "0.01", "--max-mad-ratio", "0.01", "--json-out", str(out)])
    assert json.loads(out.read_text()) == []


def test_whitespace_and_port_format_merge_flows(tmp_path):
    lines = "".join(f"{i * 60},10.0.0.5,{' 203.0.113.9' if i % 2 else '203.0.113.9'},{'0443' if i % 3 else '443.0'}\n"
                    for i in range(10))
    rows, _ = load_log(_write(tmp_path, "ts,src,dst,dport\n" + lines))
    assert {(r[2], r[3]) for r in rows} == {("203.0.113.9", "443")}


def test_clean_beacon_outranks_mad_only_flow():
    rnd = random.Random(3)
    clean = [(1000 + i * 60 + rnd.uniform(-3, 3), "c", "d", "443", 1) for i in range(40)]
    ts = [i * 30.0 for i in range(30)] + [30 * 29 + 600 + i * 30.0 for i in range(10)]
    mad_only = [(t, "m", "d", "443", 1) for t in ts]
    res = analyze(clean + mad_only)
    flagged = [r for r in res if r["flagged"]]
    assert [r["src"] for r in flagged] == ["c", "m"] and all(r["score"] > 0 for r in flagged)


def test_table_aligns_ipv6():
    res = analyze(_periodic(10, src="2001:db8::1234:5678", dst="2001:db8:ffff::abcd:1"))
    hdr, _, row = table(res).splitlines()
    assert hdr.index("DST") == row.index("2001:db8:ffff::abcd:1")
