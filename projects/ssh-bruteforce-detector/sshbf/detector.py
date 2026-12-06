"""Sliding-window SSH brute-force and password-spray detection."""
import argparse, csv, json, sys
from collections import defaultdict, deque
from datetime import datetime, timedelta
from .parser import parse_lines

def detect(events, window=300, brute_threshold=10, spray_users=5, spray_min_fails=5):
    """Return alerts. events: iterable of Event (any order).

    brute_force: >= brute_threshold failures from one IP against ONE host
                 within `window` seconds (concentrated on few users).
    password_spray: one IP failing against >= spray_users DISTINCT usernames
                 within the window (spread thin; may stay under brute_threshold).
    compromise: a success from an IP after it triggered an alert in the window.
    """
    win = timedelta(seconds=window)
    evs = sorted(events, key=lambda e: e.ts)
    by = defaultdict(list)
    for e in evs:
        by[(e.host, e.ip)].append(e)
    alerts = []
    for (host, ip), lst in by.items():
        q = deque()
        fired = {}  # kind -> last alert end ts, to suppress duplicates within a window
        for e in lst:
            if e.ok:
                for k, t in fired.items():
                    if e.ts - t <= win:
                        alerts.append(_alert("successful_login_after_attack", host, ip, e.user, e.ts, 1, [e.user], window, k))
                        break
                continue
            q.append(e)
            while q and e.ts - q[0].ts > win:
                q.popleft()
            users = sorted({x.user for x in q})
            for kind, hit in (("password_spray", len(users) >= spray_users and len(q) >= spray_min_fails),
                              ("brute_force", len(q) >= brute_threshold)):
                if hit and (kind not in fired or e.ts - fired[kind] > win):
                    # username field: the most-targeted user (brute) or "*" (spray)
                    top = max(users, key=lambda u: sum(1 for x in q if x.user == u))
                    alerts.append(_alert(kind, host, ip, "*" if kind == "password_spray" else top,
                                         e.ts, len(q), users, window))
                    fired[kind] = e.ts
    return sorted(alerts, key=lambda a: a["timestamp"])

def _alert(kind, host, ip, user, ts, n, users, window, after=None):
    a = {"type": kind, "host": host, "source_ip": ip, "username": user,
         "timestamp": ts.isoformat(), "failures": n, "distinct_users": len(users),
         "users_sample": users[:10], "window_seconds": window}
    if after:
        a["follows"] = after
    return a

def summarize(alerts):
    """Per (host, ip) summary rows for CSV."""
    agg = {}
    for a in alerts:
        r = agg.setdefault((a["host"], a["source_ip"]), {"host": a["host"], "source_ip": a["source_ip"],
            "alerts": 0, "types": set(), "max_failures": 0, "max_distinct_users": 0, "first_seen": a["timestamp"], "last_seen": a["timestamp"]})
        r["alerts"] += 1
        r["types"].add(a["type"])
        r["max_failures"] = max(r["max_failures"], a["failures"])
        r["max_distinct_users"] = max(r["max_distinct_users"], a["distinct_users"])
        r["last_seen"] = max(r["last_seen"], a["timestamp"])
        r["first_seen"] = min(r["first_seen"], a["timestamp"])
    rows = []
    for r in agg.values():
        r["types"] = "|".join(sorted(r["types"]))
        rows.append(r)
    return sorted(rows, key=lambda r: (-r["max_failures"], r["source_ip"]))

CSV_FIELDS = ["host", "source_ip", "alerts", "types", "max_failures", "max_distinct_users", "first_seen", "last_seen"]

def write_csv(rows, path):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        w.writeheader()
        w.writerows(rows)

def main(argv=None):
    ap = argparse.ArgumentParser(description="Detect SSH brute-force / password spraying in auth.log")
    ap.add_argument("log", help="path to auth.log (e.g. /var/log/auth.log)")
    ap.add_argument("--json", default="-", help="alerts JSON output path (default stdout)")
    ap.add_argument("--csv", help="summary CSV output path")
    ap.add_argument("--window", type=int, default=300, help="window seconds")
    ap.add_argument("--threshold", type=int, default=10, help="failures per window for brute force")
    ap.add_argument("--spray-users", type=int, default=5, help="distinct users per window for spray")
    ap.add_argument("--spray-min-fails", type=int, default=5, help="minimum total failures in the window for spray")
    ap.add_argument("--year", type=int, default=datetime.now().year, help="year for syslog timestamps lacking one")
    a = ap.parse_args(argv)
    if a.window <= 0 or a.threshold < 1 or a.spray_users < 2 or a.spray_min_fails < 1:
        ap.error("window>0, threshold>=1, spray-users>=2, spray-min-fails>=1 required")
    try:
        with open(a.log, errors="replace") as f:
            events = list(parse_lines(f, a.year))
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    alerts = detect(events, a.window, a.threshold, a.spray_users, a.spray_min_fails)
    out = json.dumps(alerts, indent=2)
    try:
        if a.json == "-":
            print(out)
        else:
            with open(a.json, "w") as f:
                f.write(out + "\n")
        if a.csv:
            write_csv(summarize(alerts), a.csv)
    except OSError as e:
        print(f"error: cannot write output: {e}", file=sys.stderr)
        return 2
    print(f"parsed {len(events)} events, {len(alerts)} alerts", file=sys.stderr)
    return 0

if __name__ == "__main__":
    sys.exit(main())
