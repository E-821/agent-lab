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


# ---- regressions for reviewer findings ----
def test_username_cannot_spoof_source_ip():
    e = parse_line("Dec  5 03:10:00 h sshd[1]: Failed password for invalid user x from 10.0.0.5 port 1 from 198.51.100.7 port 22 ssh2", 2026)
    assert e.ip == "198.51.100.7" and e.user == "x from 10.0.0.5 port 1"
    e = parse_line("Dec  5 03:10:00 h sshd[1]: Failed password for a from 10.0.0.5 port 1 from 198.51.100.7 port 22 ssh2", 2026)
    assert e.ip == "198.51.100.7"
    e = parse_line("Dec  5 03:10:00 h sshd[1]: Failed publickey for root from 198.51.100.7 port 22 ssh2: RSA SHA256:abc", 2026)
    assert e.ip == "198.51.100.7" and e.user == "root"

def test_feb29_in_non_leap_year_kept():
    e = parse_line("Feb 29 03:10:18 web01 sshd[1]: Failed password for root from 1.2.3.4 port 22", 2026)
    assert e is not None and (e.ts.month, e.ts.day) == (2, 29)

def test_year_rollover():
    lines = ["Dec 31 23:59:58 h sshd[1]: Failed password for root from 1.2.3.4 port 22",
             "Jan  1 00:00:02 h sshd[1]: Failed password for root from 1.2.3.4 port 22"]
    a, b = list(parse_lines(lines, 2026))
    assert (a.ts.year, b.ts.year) == (2026, 2027) and (b.ts - a.ts).total_seconds() == 4

def test_iso_offset_converted_to_utc():
    a = parse_line("2026-12-05T03:10:18+05:00 h sshd[1]: Failed password for r from 1.2.3.4 port 1", 2026)
    b = parse_line("2026-12-04T22:10:18+00:00 h sshd[1]: Failed password for r from 1.2.3.4 port 1", 2026)
    assert a.ts == b.ts

def test_source_validation():
    mk = lambda s: parse_line(f"Dec  5 03:10:00 h sshd[1]: Failed password for root from {s} port 22", 2026)
    assert mk("1.2.3.4.5.6") is None
    assert mk("2001:DB8::1").ip == "2001:db8::1"
    assert mk("fe80::1%eth0").ip == "fe80::1%eth0"
    assert mk("bad-host.example.net").ip == "bad-host.example.net"
    assert mk("bad/host!") is None

def test_unwritable_output_returns_2(tmp_path):
    log = tmp_path / "a.log"
    log.write_text("\n".join(gen()) + "\n")
    assert main([str(log), "--json", str(tmp_path / "no" / "x.json")]) == 2
    assert main([str(log), "--csv", str(tmp_path / "no" / "x.csv"), "--json", str(tmp_path / "o.json")]) == 2

def test_spray_min_fails_configurable():
    evs = [ev(i, user=f"u{i % 2}") for i in range(4)]
    assert detect(evs, brute_threshold=50, spray_users=2) == []
    assert len(detect(evs, brute_threshold=50, spray_users=2, spray_min_fails=4)) == 1

def test_cli_spray_min_fails(tmp_path):
    log = tmp_path / "a.log"
    log.write_text("".join(f"Dec  5 03:10:0{i} h sshd[1]: Failed password for u{i%2} from 1.2.3.4 port 22 ssh2\n" for i in range(4)))
    j = tmp_path / "o.json"
    main([str(log), "--json", str(j), "--spray-users", "2", "--spray-min-fails", "4", "--threshold", "50"])
    assert [a["type"] for a in json.loads(j.read_text())] == ["password_spray"]
