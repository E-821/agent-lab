import argparse
import csv
import json
import sys

from .core import SEV_ORDER, load_epss, load_report, prioritize


def main(argv=None):
    ap = argparse.ArgumentParser(prog="prioritizer", description="Rank Trivy findings by exploitability + severity")
    ap.add_argument("report", help="Trivy JSON report (trivy image -f json ...)")
    ap.add_argument("--epss", required=True, help="local EPSS snapshot CSV (cve,epss,percentile)")
    ap.add_argument("--format", choices=["table", "json", "csv"], default="table")
    ap.add_argument("--min-severity", choices=SEV_ORDER, default="UNKNOWN")
    ap.add_argument("--top", type=int, default=0, help="only show top N")
    ap.add_argument("--fail-above", type=float, default=None, help="exit 1 if any score exceeds this (CI gate); checks ALL findings, not only those shown")
    a = ap.parse_args(argv)
    try:
        findings = prioritize(load_report(a.report), load_epss(a.epss))
    except (OSError, ValueError) as e:  # JSONDecodeError is a ValueError
        print(f"error: {e}", file=sys.stderr)
        return 2
    cut = SEV_ORDER.index(a.min_severity)
    shown = [f for f in findings if SEV_ORDER.index(f.severity) <= cut]
    if a.top > 0:
        shown = shown[: a.top]
    if a.format == "json":
        print(json.dumps([f.__dict__ for f in shown], indent=2))
    elif a.format == "csv":
        w = csv.writer(sys.stdout)
        w.writerow(["score", "cve", "severity", "cvss", "epss", "package", "installed", "fixed", "remediation"])
        for f in shown:
            w.writerow([f.score, f.cve, f.severity, f.cvss, f.epss if f.epss_known else "", f.package, f.installed, f.fixed, f.remediation])
    else:
        print(f"{'SCORE':>5}  {'CVE':<16} {'SEV':<8} {'EPSS':>6}  PACKAGE / REMEDIATION")
        for f in shown:
            e = f"{f.epss:.3f}" if f.epss_known else "n/a"
            print(f"{f.score:>5}  {f.cve:<16} {f.severity:<8} {e:>6}  {f.package} {f.installed}\n{'':>41}-> {f.remediation}")
        print(f"\n{len(shown)} of {len(findings)} findings shown")
    if a.fail_above is not None and any(f.score > a.fail_above for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
