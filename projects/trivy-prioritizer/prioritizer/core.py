"""Parse Trivy JSON, enrich with EPSS snapshot, score, and suggest remediations.

Defensive triage only: output is a ranked list plus upgrade/rebuild advice.
"""
import csv
import json
from dataclasses import dataclass, field

SEVERITY_WEIGHT = {"CRITICAL": 1.0, "HIGH": 0.75, "MEDIUM": 0.45, "LOW": 0.2, "UNKNOWN": 0.1}
SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]


@dataclass
class Finding:
    cve: str
    package: str
    installed: str
    fixed: str
    severity: str
    cvss: float
    epss: float
    percentile: float
    target: str
    pkg_type: str
    title: str = ""
    score: float = 0.0
    remediation: str = ""
    epss_known: bool = False


def load_epss(path):
    """Load a CSV snapshot (cve,epss,percentile). Skips malformed rows."""
    out = {}
    with open(path, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            try:
                out[row["cve"].strip().upper()] = (float(row["epss"]), float(row.get("percentile") or 0))
            except (KeyError, ValueError, AttributeError):
                continue
    return out


def _cvss(vuln):
    """Best available CVSS v3 score across sources (nvd preferred), else 0."""
    src = vuln.get("CVSS") or {}
    scores = []
    for name, d in src.items():
        v = (d or {}).get("V3Score")
        if isinstance(v, (int, float)):
            scores.append((name != "nvd", -v, v))
    return min(scores)[2] if scores else 0.0


def parse_trivy(doc):
    """Yield Findings from a Trivy report dict (schema v2). Raises ValueError if shape is wrong."""
    if not isinstance(doc, dict) or not isinstance(doc.get("Results", []), list):
        raise ValueError("not a Trivy JSON report (expected object with 'Results' list)")
    for res in doc.get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            sev = str(v.get("Severity", "UNKNOWN")).upper()
            yield Finding(
                cve=str(v.get("VulnerabilityID", "")).upper(),
                package=v.get("PkgName", "?"),
                installed=v.get("InstalledVersion", "?"),
                fixed=v.get("FixedVersion", "") or "",
                severity=sev if sev in SEVERITY_WEIGHT else "UNKNOWN",
                cvss=_cvss(v),
                epss=0.0, percentile=0.0,
                target=res.get("Target", ""),
                pkg_type=res.get("Type", ""),
                title=v.get("Title", "") or "",
            )


def score(f):
    """0-100 priority. Exploit likelihood dominates; severity/CVSS set the impact.

    score = 100 * (0.5*epss_rank + 0.3*severity + 0.2*cvss/10), where epss_rank blends the
    raw probability and the percentile so a 1% EPSS in the 80th percentile still counts.
    """
    epss_rank = max(f.epss, 0.5 * f.percentile) if f.epss_known else 0.0
    cvss = f.cvss if f.cvss else SEVERITY_WEIGHT[f.severity] * 10
    return round(100 * (0.5 * epss_rank + 0.3 * SEVERITY_WEIGHT[f.severity] + 0.2 * cvss / 10), 1)


def best_fix(fixed):
    """Trivy may list several fixed versions ('2.17.1, 2.12.4'); return first, cleaned."""
    parts = [p.strip() for p in fixed.split(",") if p.strip()]
    return parts[0] if parts else ""


def remediation(f):
    if f.fixed:
        ver = best_fix(f.fixed)
        if f.pkg_type in ("debian", "ubuntu", "alpine", "redhat", "centos", "amazon", "rocky", "alma"):
            return f"Rebuild image from an updated base / upgrade OS package {f.package} to {ver}"
        return f"Upgrade {f.package} from {f.installed} to >= {ver} and rebuild the image"
    if f.pkg_type in ("debian", "ubuntu", "alpine", "redhat", "centos"):
        return f"No fix published: rebuild on a newer base image, or remove {f.package} if unused (e.g. distroless/slim)"
    return f"No fix published: remove or replace {f.package}, or add a compensating control and re-scan later"


def prioritize(doc, epss):
    findings, seen = [], set()
    for f in parse_trivy(doc):
        key = (f.cve, f.package, f.installed, f.target)
        if key in seen:
            continue
        seen.add(key)
        if f.cve in epss:
            f.epss, f.percentile = epss[f.cve]
            f.epss_known = True
        f.score = score(f)
        f.remediation = remediation(f)
        findings.append(f)
    findings.sort(key=lambda f: (-f.score, SEV_ORDER.index(f.severity), f.cve, f.package))
    return findings


def load_report(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)
