import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from nginx_analyzer.parser import parse_line, parse_lines
from nginx_analyzer.analyzer import analyze, classify_ua
from nginx_analyzer.report import render, esc
from nginx_analyzer.generate import generate
from nginx_analyzer.cli import main

L = '203.0.113.5 - - [05/Dec/2026:10:00:00 +0000] "GET /x HTTP/1.1" 404 10 "-" "%s"'


def test_parse_ok():
    e = parse_line(L % "curl/8.0")
    assert (e.ip, e.status, e.path, e.method, e.ua) == ("203.0.113.5", 404, "/x", "GET", "curl/8.0")
    assert e.time.year == 2026


def test_parse_malformed_and_dash_size():
    assert parse_line("garbage") is None
    assert parse_line(L.replace(" 10 ", " - ") % "a").size == 0


def test_escaped_quote_in_ua():
    e = parse_line(L % r'evil \"quoted\" agent')
    assert e is not None and "quoted" in e.ua


def test_classify():
    assert classify_ua("sqlmap/1.7") == "SQL injection tool"
    assert classify_ua("Mozilla/5.0 Chrome") == ""
    assert classify_ua("-") == "empty user agent"


def test_flood_detection_window():
    lines = [f'203.0.113.8 - - [05/Dec/2026:10:00:{i:02d} +0000] "GET /a{i} HTTP/1.1" 404 1 "-" "Mozilla"' for i in range(30)]
    r = analyze(parse_lines(lines), flood_threshold=20)
    assert r.flood_ips and r.flood_ips[0]["peak"] == 30


def test_slow_404s_not_flood():
    lines = [f'203.0.113.8 - - [05/Dec/2026:{h:02d}:00:00 +0000] "GET /a HTTP/1.1" 404 1 "-" "Mozilla"' for h in range(24)]
    assert analyze(parse_lines(lines), flood_threshold=5).flood_ips == []


def test_synthetic_log_end_to_end():
    r = analyze(parse_lines(generate()))
    assert r.malformed == 1
    assert "203.0.113.7" in r.scanners and "203.0.113.9" in r.scanners
    assert r.flood_ips[0]["ip"] == "203.0.113.7"


def test_report_escapes_markdown_and_controls():
    assert "|" not in esc("a|b").replace("\\|", "")
    assert "\x1b" not in esc("\x1b[31mred")
    ua = "sqlmap|<script>\x1b[2J"
    r = analyze(parse_lines([L % ua]))
    md = render(r)
    assert "<script>" not in md and "\x1b" not in md


def test_cli(tmp_path):
    log = tmp_path / "a.log"
    log.write_text("\n".join(generate()) + "\n")
    out = tmp_path / "r.md"
    assert main([str(log), "--out", str(out)]) == 0
    assert "## 404 hotspots" in out.read_text()
    assert main([str(tmp_path / "nope.log")]) == 2
