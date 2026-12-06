"""Parse Trivy JSON, enrich with EPSS snapshot, score, and suggest remediations.

Defensive triage only: output is a ranked list plus upgrade/rebuild advice.
"""
import csv
import json
import math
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
    os_pkg: bool = False   # Trivy Class "os-pkgs": fixed by the distro / base image
    pkg_path: str = ""     # e.g. which jar; the same library can be vulnerable at several paths
    score: float = 0.0
    remediation: str = ""
    epss_known: bool = False


def _prob(text):
    """Parse a probability in [0, 1]; raise ValueError for nan/inf/out-of-range."""
    v = float(text)
    if not math.isfinite(v) or not 0.0 <= v <= 1.0:
        raise ValueError(f"probability out of range: {text!r}")
    return v


def load_epss(path):
    """Load a CSV snapshot (cve,epss,percentile).

    Accepts the real FIRST download format (leading '#model_version...' comment line) and a
    UTF-8 BOM. Skips malformed rows (non-numeric, nan/inf, outside 0..1). Raises ValueError
    if the header has no cve/epss columns, so a wrong file cannot silently disable EPSS.
    """
    out = {}
    with open(path, newline="", encoding="utf-8-sig") as fh:
        lines = (ln for ln in fh if not ln.lstrip().startswith("#"))
        rd = csv.DictReader(lines)
        cols = {(c or "").strip().lower() for c in (rd.fieldnames or [])}
        if not {"cve", "epss"} <= cols:
            raise ValueError("EPSS file needs a header with 'cve' and 'epss' columns")
        for row in rd:
            row = {(k or "").strip().lower(): v for k, v in row.items()}
            try:
                out[row["cve"].strip().upper()] = (_prob(row["epss"]), _prob(row.get("percentile") or 0))
            except (KeyError, ValueError, AttributeError):
                continue
    return out


def _cvss(vuln):
    """Best available CVSS v3 score across sources (nvd preferred), else 0."""
    src = vuln.get("CVSS") or {}
    if not isinstance(src, dict):
        raise ValueError("'CVSS' must be an object")
    scores = []
    for name, d in src.items():
        v = d.get("V3Score") if isinstance(d, dict) else None
        if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) and 0 <= v <= 10:
            scores.append((name != "nvd", -v, v))
    return min(scores)[2] if scores else 0.0


def _text(v, key, default=""):
    x = v.get(key, default)
    if x is None:
        return default
    if not isinstance(x, (str, int, float)) or isinstance(x, bool):
        raise ValueError(f"'{key}' must be a string")
    return str(x)


# Fallback when a report has no "Class" field (older Trivy): known OS package types
OS_TYPES = {"alpine", "amazon", "cbl-mariner", "azurelinux", "centos", "chainguard", "debian", "oracle",
            "photon", "redhat", "rocky", "alma", "suse linux enterprise server", "opensuse", "opensuse.leap",
            "opensuse.tumbleweed", "ubuntu", "wolfi", "bottlerocket", "echo", "minimos"}


def _is_os(res):
    cls = res.get("Class")
    if isinstance(cls, str) and cls:
        return cls == "os-pkgs"
    return _text(res, "Type").lower() in OS_TYPES


def parse_trivy(doc):
    """Yield Findings from a Trivy report dict (schema v2). Raises ValueError if shape is wrong."""
    if not isinstance(doc, dict) or not isinstance(doc.get("Results") or [], list):
        raise ValueError("not a Trivy JSON report (expected object with 'Results' list)")
    for res in doc.get("Results") or []:
        if not isinstance(res, dict):
            raise ValueError("each entry of 'Results' must be an object")
        vulns = res.get("Vulnerabilities") or []
        if not isinstance(vulns, list):
            raise ValueError("'Vulnerabilities' must be a list")
        for v in vulns:
            if not isinstance(v, dict):
                raise ValueError("each entry of 'Vulnerabilities' must be an object")
            sev = _text(v, "Severity", "UNKNOWN").upper()
            yield Finding(
                cve=_text(v, "VulnerabilityID").upper(),
                package=_text(v, "PkgName", "?"),
                installed=_text(v, "InstalledVersion", "?"),
                fixed=_text(v, "FixedVersion"),
                severity=sev if sev in SEVERITY_WEIGHT else "UNKNOWN",
                cvss=_cvss(v),
                epss=0.0, percentile=0.0,
                target=_text(res, "Target"),
                pkg_type=_text(res, "Type"),
                title=_text(v, "Title"),
                os_pkg=_is_os(res),
                pkg_path=_text(v, "PkgPath"),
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
    ver = best_fix(f.fixed)
    if ver:
        if f.os_pkg:
            return f"Rebuild image from an updated base / upgrade OS package {f.package} to {ver}"
        return f"Upgrade {f.package} from {f.installed} to >= {ver} and rebuild the image"
    if f.os_pkg:
        return f"No fix published: rebuild on a newer base image, or remove {f.package} if unused (e.g. distroless/slim)"
    return f"No fix published: remove or replace {f.package}, or add a compensating control and re-scan later"


def prioritize(doc, epss):
    findings, seen = [], set()
    for f in parse_trivy(doc):
        key = (f.cve, f.package, f.installed, f.target, f.pkg_path)
        if f.cve and key in seen:  # entries without an ID are never merged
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
    with open(path, encoding="utf-8-sig") as fh:  # tolerate a BOM (Windows/PowerShell redirects)
        return json.load(fh)
