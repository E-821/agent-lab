import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from prioritizer.__main__ import main
from prioritizer.core import Finding, load_epss, load_report, parse_trivy, prioritize, remediation

D = os.path.join(os.path.dirname(__file__), "..", "data")
SAMPLE, EPSS = os.path.join(D, "sample_trivy.json"), os.path.join(D, "epss_snapshot.csv")


def run():
    return prioritize(load_report(SAMPLE), load_epss(EPSS))


def test_parses_all_and_handles_result_without_vulns():
    assert len(list(parse_trivy(load_report(SAMPLE)))) == 7


def test_ordering_exploited_first():
    r = run()
    assert r[0].cve == "CVE-2021-44228"
    assert r[1].cve == "CVE-2023-44487"  # high EPSS beats critical-with-low-EPSS
    scores = [f.score for f in r]
    assert scores == sorted(scores, reverse=True)


def test_epss_beats_severity():
    r = {f.cve: f for f in run()}
    assert r["CVE-2023-4911"].score > r["CVE-2019-8457"].score  # HIGH/42% > CRITICAL/0.1%


def test_unknown_epss_flagged_not_crash():
    f = {f.cve: f for f in run()}["CVE-2024-99999"]
    assert not f.epss_known and f.cvss == 0.0 and f.score > 0


def test_cvss_falls_back_to_other_source():
    assert {f.cve: f for f in run()}["CVE-2023-38545"].cvss == 7.5


def test_remediation_text():
    r = {f.cve: f for f in run()}
    assert "Upgrade log4j-core" in r["CVE-2021-44228"].remediation and "2.17.1" in r["CVE-2021-44228"].remediation
    assert "No fix published" in r["CVE-2019-8457"].remediation
    assert "base" in r["CVE-2023-4911"].remediation


def test_dedup():
    doc = load_report(SAMPLE)
    doc["Results"].append(doc["Results"][0])
    assert len(prioritize(doc, {})) == 7


def test_bad_shape():
    with pytest.raises(ValueError):
        list(parse_trivy([1, 2]))


def test_malformed_epss_rows_skipped(tmp_path):
    p = tmp_path / "e.csv"
    p.write_text("cve,epss,percentile\nCVE-1-1,abc,0\nCVE-2-2,0.5,0.9\n")
    assert list(load_epss(str(p))) == ["CVE-2-2"]


def test_cli_json_and_gate(capsys):
    assert main([SAMPLE, "--epss", EPSS, "--format", "json", "--top", "2"]) == 0
    assert len(json.loads(capsys.readouterr().out)) == 2
    assert main([SAMPLE, "--epss", EPSS, "--fail-above", "50"]) == 1


def test_cli_errors(tmp_path, capsys):
    bad = tmp_path / "b.json"
    bad.write_text("{nope")
    assert main([str(bad), "--epss", EPSS]) == 2
    assert main([str(tmp_path / "missing.json"), "--epss", EPSS]) == 2
