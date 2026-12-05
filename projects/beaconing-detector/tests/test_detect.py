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
    assert not analyze([(i * 0.1, "a", "b", "80", 0) for i in range(50)])[0]["flagged"]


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
