"""Detection logic: scanner UAs, 404 floods, top user agents."""
import re
from urllib.parse import unquote
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Dict, List

SCANNER_SIGS = {
    "sqlmap": "SQL injection tool", "nikto": "web vuln scanner",
    "nmap": "Nmap scripting engine", "masscan": "mass port scanner",
    "zgrab": "banner grabber", "gobuster": "directory brute-forcer",
    "dirbuster": "directory brute-forcer", "dirb": "directory brute-forcer",
    "wfuzz": "fuzzer", "ffuf": "fuzzer", "nuclei": "template scanner",
    "acunetix": "commercial scanner", "nessus": "commercial scanner",
    "openvas": "vuln scanner", "wpscan": "WordPress scanner",
    "hydra": "credential brute-forcer", "python-requests": "scripted client",
    "go-http-client": "scripted client", "curl/": "command-line client",
}
# Signatures must not be glued to other letters/digits ("Hydrabad" != "hydra").
SCANNER_RE = re.compile(
    "|".join(r"(?<![a-z0-9])" + re.escape(k) + (r"(?![a-z0-9])" if k[-1].isalnum() else "")
             for k in SCANNER_SIGS), re.I)
PROBE_RE = re.compile(r"(\.env|\.git/|wp-login|wp-admin|phpmyadmin|/etc/passwd|\.\./|xmlrpc\.php|/\.aws)", re.I)


def decode_path(path: str, max_rounds: int = 5) -> str:
    """Percent-decode repeatedly so %2e%2e / %252e evasions still match."""
    for _ in range(max_rounds):
        dec = unquote(path)
        if dec == path:
            break
        path = dec
    return path


def classify_ua(ua: str) -> str:
    """Return a reason string if the UA looks like a scanner, else ''."""
    if ua in ("", "-"):
        return "empty user agent"
    m = SCANNER_RE.search(ua)
    if m:
        return SCANNER_SIGS[m.group(0).lower()]
    return ""


@dataclass
class Result:
    total: int = 0
    malformed: int = 0
    scanners: Dict[str, dict] = field(default_factory=dict)
    not_found_by_ip: Counter = field(default_factory=Counter)
    not_found_by_path: Counter = field(default_factory=Counter)
    flood_ips: List[dict] = field(default_factory=list)
    top_uas: List[tuple] = field(default_factory=list)
    status_counts: Counter = field(default_factory=Counter)


def analyze(entries, flood_threshold=20, window_seconds=60) -> Result:
    if window_seconds < 1:
        raise ValueError("window_seconds must be >= 1")
    r = Result()
    ua_counts = Counter()
    ips_404_times = defaultdict(list)
    scan = defaultdict(lambda: {"reasons": set(), "uas": set(), "requests": 0, "probes": 0})
    for e in entries:
        r.total += 1
        if e is None:
            r.malformed += 1
            continue
        r.status_counts[e.status] += 1
        ua_counts[e.ua] += 1
        reason = classify_ua(e.ua)
        probe = bool(PROBE_RE.search(decode_path(e.path)))
        if reason or probe:
            s = scan[e.ip]
            s["requests"] += 1
            s["uas"].add(e.ua)
            if reason:
                s["reasons"].add(reason)
            if probe:
                s["probes"] += 1
                s["reasons"].add("probes sensitive paths")
        if e.status == 404:
            r.not_found_by_ip[e.ip] += 1
            r.not_found_by_path[e.path.split("?")[0]] += 1
            if e.time:
                ips_404_times[e.ip].append(e.time.timestamp())
    for ip, ts in ips_404_times.items():
        ts.sort()
        best, lo = 0, 0
        for hi in range(len(ts)):
            while ts[hi] - ts[lo] > window_seconds:
                lo += 1
            best = max(best, hi - lo + 1)
        # 404s with unparseable timestamps could fall in any window, so count
        # them all (conservative upper bound on the peak).
        total = r.not_found_by_ip[ip]
        best += total - len(ts)
        if best >= flood_threshold:
            r.flood_ips.append({"ip": ip, "peak": best, "total": total})
    # IPs whose 404s all lack timestamps: fall back to total count
    for ip, n in r.not_found_by_ip.items():
        if ip not in ips_404_times and n >= flood_threshold:
            r.flood_ips.append({"ip": ip, "peak": n, "total": n})
    r.flood_ips.sort(key=lambda d: -d["peak"])
    r.scanners = {ip: {**v, "reasons": sorted(v["reasons"]), "uas": sorted(v["uas"])}
                  for ip, v in scan.items()}
    r.top_uas = ua_counts.most_common(10)
    return r
