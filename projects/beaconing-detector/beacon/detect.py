"""Beaconing detection: periodic connection patterns via inter-arrival statistics."""
import csv
import math
import statistics
from collections import defaultdict
from datetime import datetime, timezone


def parse_ts(s):
    s = s.strip()
    try:
        v = float(s)
    except ValueError:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return d.timestamp()
    if not math.isfinite(v):  # float() accepts nan/inf, which poison the statistics
        raise ValueError(f"non-finite timestamp: {s!r}")
    return v


REQUIRED = ("ts", "src", "dst", "dport")
MIN_EVENTS_FLOOR = 5  # 4+ intervals: fewer can't establish a period (2 events always look "perfect")


def _port(p):
    """Normalise a port so '443', ' 443', '0443' and '443.0' are one flow."""
    p = p.strip()
    try:
        return str(int(float(p)))
    except ValueError:
        return p


def _bytes(b):
    """Optional size field: '312', '312.0', '1e3' -> int; anything else -> 0 (never drops the event)."""
    try:
        v = float(b)
        return int(v) if math.isfinite(v) else 0
    except (TypeError, ValueError):
        return 0


def load_log(path):
    """CSV with header: ts,src,dst,dport[,bytes]. Malformed rows are skipped and counted.

    A UTF-8 BOM and header case/whitespace are tolerated; a header missing a required column
    raises ValueError (instead of every row being silently skipped as malformed)."""
    rows, bad = [], 0
    with open(path, newline="", encoding="utf-8-sig") as f:
        rd = csv.DictReader(f)
        rd.fieldnames = [(n or "").strip().lower() for n in (rd.fieldnames or [])]
        missing = [k for k in REQUIRED if k not in rd.fieldnames]
        if missing:
            raise ValueError(f"{path}: header is missing column(s) {missing} (got {rd.fieldnames})")
        for r in rd:
            try:
                # DictReader fills missing trailing fields with None: treat as malformed
                vals = {k: (r.get(k) or "").strip() for k in REQUIRED}
                if not all(vals.values()):
                    raise ValueError("missing field")
                rows.append((parse_ts(vals["ts"]), vals["src"], vals["dst"], _port(vals["dport"]),
                             _bytes(r.get("bytes"))))
            except (KeyError, ValueError, TypeError):
                bad += 1
    return rows, bad


def checkins(ts, min_period):
    """Collapse events closer than min_period into one check-in (an implant may open several
    connections per check-in); returns the check-in start times."""
    out = []
    for t in ts:
        if not out or t - last >= min_period:
            out.append(t)
        last = t
    return out


def analyze(rows, min_events=8, max_cv=0.25, min_period=1.0, max_mad_ratio=0.2):
    """Group by (src,dst,dport); flag flows whose inter-arrival times are regular.

    cv = std/mean of intervals (0 = perfectly periodic). mad_ratio = median absolute
    deviation / median, robust to a few missed or delayed check-ins. A flow is flagged
    if it has enough events, a period >= min_period and (cv <= max_cv or mad_ratio <= max_mad_ratio).
    """
    flows = defaultdict(list)
    for ts, src, dst, port, size in rows:
        flows[(src, dst, port)].append((ts, size))
    out = []
    for (src, dst, port), ev in flows.items():
        ts = sorted(t for t, _ in ev)
        ci = checkins(ts, min_period)
        if len(ci) < max(min_events, MIN_EVENTS_FLOOR):
            continue
        iv = [b - a for a, b in zip(ci, ci[1:])]
        mean = statistics.fmean(iv)
        if mean <= 0:
            continue
        med = statistics.median(iv)
        cv = statistics.pstdev(iv) / mean
        mad = statistics.median(abs(x - med) for x in iv)
        mad_ratio = mad / med if med > 0 else float("inf")
        sizes = [s for _, s in ev]
        flagged = med >= min_period and (cv <= max_cv or mad_ratio <= max_mad_ratio)
        # both statistics count (each capped at 1): a flow that only passes the MAD test ranks
        # below a clean beacon, and every flagged flow still scores > 0
        score = max(0.0, 1 - (min(cv, 1.0) + min(mad_ratio, 1.0)) / 2) if flagged else 0.0
        out.append({
            "src": src, "dst": dst, "dport": port, "events": len(ts), "checkins": len(ci),
            "period_s": round(med, 3), "cv": round(cv, 4), "mad_ratio": round(mad_ratio, 4),
            "mean_bytes": round(statistics.fmean(sizes), 1),
            "score": round(score, 3), "flagged": flagged,
        })
    out.sort(key=lambda r: (-r["score"], -r["events"]))
    return out
