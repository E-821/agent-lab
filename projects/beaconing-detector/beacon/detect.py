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


def load_log(path):
    """CSV with header: ts,src,dst,dport[,bytes]. Malformed rows are skipped and counted."""
    rows, bad = [], 0
    with open(path, newline="") as f:
        for r in csv.DictReader(f):
            try:
                # DictReader fills missing trailing fields with None: treat as malformed
                if any(r.get(k) in (None, "") for k in ("ts", "src", "dst", "dport")):
                    raise ValueError("missing field")
                rows.append((parse_ts(r["ts"]), r["src"], r["dst"], str(r["dport"]),
                             int(r.get("bytes") or 0)))
            except (KeyError, ValueError, TypeError):
                bad += 1
    return rows, bad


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
        if len(ts) < max(min_events, 2):  # need >= 1 interval
            continue
        iv = [b - a for a, b in zip(ts, ts[1:])]
        mean = statistics.fmean(iv)
        if mean <= 0:
            continue
        med = statistics.median(iv)
        cv = statistics.pstdev(iv) / mean
        mad = statistics.median(abs(x - med) for x in iv)
        mad_ratio = mad / med if med > 0 else float("inf")
        sizes = [s for _, s in ev]
        flagged = med >= min_period and (cv <= max_cv or mad_ratio <= max_mad_ratio)
        score = max(0.0, 1 - min(cv, mad_ratio)) if flagged else 0.0
        out.append({
            "src": src, "dst": dst, "dport": port, "events": len(ts),
            "period_s": round(med, 3), "cv": round(cv, 4), "mad_ratio": round(mad_ratio, 4),
            "mean_bytes": round(statistics.fmean(sizes), 1),
            "score": round(score, 3), "flagged": flagged,
        })
    out.sort(key=lambda r: (-r["score"], -r["events"]))
    return out
