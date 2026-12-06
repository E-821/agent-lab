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


# ---- regressions from independent review ----
def _report(**vuln):
    base = {"VulnerabilityID": "CVE-1", "PkgName": "a", "InstalledVersion": "1", "Severity": "HIGH"}
    base.update(vuln)
    return {"Results": [{"Target": "t", "Type": "pip", "Vulnerabilities": [base]}]}


def test_epss_real_first_format_with_comment_line(tmp_path):
    p = tmp_path / "e.csv"
    p.write_text("#model_version:v2025.03.14,score_date:2025-01-01\ncve,epss,percentile\nCVE-1,0.5,0.9\n")
    assert load_epss(str(p)) == {"CVE-1": (0.5, 0.9)}


def test_epss_bom_file(tmp_path):
    p = tmp_path / "e.csv"
    p.write_bytes(b"\xef\xbb\xbfcve,epss,percentile\nCVE-1,0.5,0.9\n")
    assert "CVE-1" in load_epss(str(p))


def test_epss_wrong_header_is_error_not_silent(tmp_path, capsys):
    p = tmp_path / "e.csv"
    p.write_text("id,score\nCVE-1,0.5\n")
    with pytest.raises(ValueError):
        load_epss(str(p))
    assert main([SAMPLE, "--epss", str(p)]) == 2


@pytest.mark.parametrize("bad", ["nan", "inf", "-0.1", "5.0"])
def test_epss_rejects_nonfinite_and_out_of_range(tmp_path, bad):
    p = tmp_path / "e.csv"
    p.write_text(f"cve,epss,percentile\nCVE-2,{bad},0\nCVE-3,0.1,{bad}\nCVE-4,0.2,0.3\n")
    assert list(load_epss(str(p))) == ["CVE-4"]


@pytest.mark.parametrize("v", [float("nan"), float("inf"), 99.0, True])
def test_cvss_ignores_invalid_scores(v):
    doc = _report(CVSS={"nvd": {"V3Score": v}})
    f = prioritize(doc, {})[0]
    assert f.cvss == 0.0 and f.score == f.score and f.score <= 100


@pytest.mark.parametrize("doc", [
    {"Results": [1]},
    {"Results": [{"Vulnerabilities": ["x"]}]},
    {"Results": [{"Vulnerabilities": {"a": 1}}]},
    _report(CVSS=[1]),
    _report(FixedVersion=["1"]),
    _report(PkgName={"x": 1}),
])
def test_malformed_shapes_raise_valueerror(doc):
    with pytest.raises(ValueError):
        prioritize(doc, {})


def test_malformed_shape_cli_exit_2(tmp_path, capsys):
    bad = tmp_path / "b.json"
    bad.write_text('{"Results":[1]}')
    assert main([str(bad), "--epss", EPSS]) == 2
    assert "error" in capsys.readouterr().err


def test_separator_only_fixed_version_means_no_fix():
    f = prioritize(_report(FixedVersion=","), {})[0]
    assert "No fix published" in f.remediation and ">=  " not in f.remediation


def test_results_null_is_empty_report():
    assert prioritize({"Results": None}, {}) == []



# ---- regression tests for the second review ----
from prioritizer.core import prioritize as _prio, load_report as _load


def _v(i, p="openssl", path=None):
    return {"VulnerabilityID": i, "PkgName": p, "InstalledVersion": "1", "Severity": "HIGH",
            **({"PkgPath": path} if path else {})}


def test_os_packages_get_base_image_advice_for_all_distros():
    doc = {"Results": [{"Target": "a", "Class": "os-pkgs", "Type": t, "Vulnerabilities": [_v(f"CVE-{t}")]}
                       for t in ("amazon", "oracle", "rocky", "wolfi")]
                      + [{"Target": "b", "Type": "suse linux enterprise server", "Vulnerabilities": [_v("CVE-s")]}]}
    assert all("base image" in f.remediation for f in _prio(doc, {}))
    lang = {"Results": [{"Target": "j", "Class": "lang-pkgs", "Type": "jar", "Vulnerabilities": [_v("CVE-j", "log4j")]}]}
    assert "remove or replace log4j" in _prio(lang, {})[0].remediation


def test_same_library_at_two_paths_and_id_less_entries_are_kept():
    doc = {"Results": [{"Target": "J", "Class": "lang-pkgs", "Type": "jar", "Vulnerabilities": [
        _v("CVE-3", "log4j", "a.jar"), _v("CVE-3", "log4j", "b.jar"), _v("CVE-3", "log4j", "a.jar"),
        _v("", "x"), _v("", "x")]}]}
    assert len(_prio(doc, {})) == 4


def test_report_with_bom_loads(tmp_path):
    p = tmp_path / "r.json"; p.write_bytes(b"\xef\xbb\xbf" + b'{"Results": []}')
    assert _load(p) == {"Results": []}
