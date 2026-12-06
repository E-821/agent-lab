import json
from datetime import datetime, timedelta
from sshbf.parser import parse_line, parse_lines, Event
from sshbf.detector import detect, summarize, main
from sshbf.generate import gen

def ev(sec, user="root", ip="198.51.100.1", ok=False, host="h"):
    return Event(datetime(2026, 1, 1) + timedelta(seconds=sec), host, user, ip, ok)

def test_parse_failed_and_invalid():
    e = parse_line("Dec  5 03:10:00 web01 sshd[1234]: Failed password for invalid user a b from 203.0.113.5 port 22 ssh2", 2026)
    assert e and e.user == "a b" and e.ip == "203.0.113.5" and not e.ok
    e = parse_line("Dec  5 03:10:00 web01 sshd[1]: Failed password for root from 2001:db8::1 port 22 ssh2", 2026)
    assert e.ip == "2001:db8::1"

def test_parse_accept_iso_and_garbage():
    e = parse_line("2026-12-05T03:10:00+00:00 h sshd[9]: Accepted publickey for bob from 192.0.2.1 port 1 ssh2", 2026)
    assert e.ok and e.user == "bob"
    assert parse_line("garbage", 2026) is None
    assert parse_line("Dec  5 03:10:00 h cron[1]: Failed password for x from 1.2.3.4", 2026) is None
    assert parse_line("Foo  5 03:10:00 h sshd[1]: Failed password for x from 1.2.3.4", 2026) is None

def test_invalid_user_notice_not_double_counted():
    lines = ["Dec  5 03:10:00 h sshd[1]: Invalid user x from 192.0.2.1 port 1",
             "Dec  5 03:10:00 h sshd[1]: Failed password for invalid user x from 192.0.2.1 port 1 ssh2"]
    assert len(list(parse_lines(lines, 2026))) == 1

def test_brute_force_threshold():
    assert detect([ev(i) for i in range(9)], brute_threshold=10) == []
    a = detect([ev(i) for i in range(10)], brute_threshold=10)
    assert [x["type"] for x in a] == ["brute_force"] and a[0]["username"] == "root"

def test_window_respected():
    assert detect([ev(i * 100) for i in range(10)], window=300, brute_threshold=10) == []

def test_spray_below_brute_threshold():
    a = detect([ev(i, user=f"u{i}") for i in range(6)], brute_threshold=50, spray_users=5)
    assert [x["type"] for x in a] == ["password_spray"] and a[0]["username"] == "*"

def test_few_users_not_spray():
    assert detect([ev(i, user="a" if i % 2 else "b") for i in range(8)], brute_threshold=50, spray_users=5) == []

def test_separate_ips_not_merged():
    evs = [ev(i, ip=f"198.51.100.{i}") for i in range(20)]
    assert detect(evs) == []

def test_dedupe_continuous_attack():
    a = detect([ev(i) for i in range(100)], window=300, brute_threshold=10)
    assert len(a) == 1

def test_success_after_attack():
    evs = [ev(i) for i in range(10)] + [ev(20, user="bob", ok=True)]
    assert "successful_login_after_attack" in [x["type"] for x in detect(evs)]
    assert detect([ev(0, ok=True)]) == []

def test_unsorted_input():
    evs = [ev(i) for i in range(10)][::-1]
    assert len(detect(evs)) == 1

def test_summary_rows():
    rows = summarize(detect([ev(i) for i in range(12)]))
    assert rows[0]["source_ip"] == "198.51.100.1" and rows[0]["max_failures"] >= 10

def test_end_to_end(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("\n".join(gen()) + "\n")
    j, c = tmp_path / "a.json", tmp_path / "s.csv"
    assert main([str(log), "--json", str(j), "--csv", str(c), "--year", "2026"]) == 0
    alerts = json.loads(j.read_text())
    by = {(a["source_ip"], a["type"]) for a in alerts}
    assert ("198.51.100.7", "brute_force") in by
    assert ("203.0.113.99", "password_spray") in by
    assert ("198.51.100.23", "successful_login_after_attack") in by
    assert not any(a["source_ip"] == "192.0.2.10" for a in alerts)
    assert c.read_text().startswith("host,source_ip")

def test_missing_file(tmp_path):
    assert main([str(tmp_path / "nope")]) == 2
