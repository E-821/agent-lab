import argparse
import csv
import json
import sys

from .engine import load_logs, load_rules, run


def main(argv=None):
    ap = argparse.ArgumentParser(description="Run Sigma rules against sample JSON logs")
    ap.add_argument("rules", help="rule file or directory")
    ap.add_argument("logs", help="log file or directory (.json/.jsonl)")
    ap.add_argument("--json", dest="json_out")
    ap.add_argument("--csv", dest="csv_out")
    ap.add_argument("--preview", type=int, default=2, help="matched events to show per rule")
    ap.add_argument("--fail-on-silent", action="store_true", help="exit 1 if any rule never fires")
    a = ap.parse_args(argv)

    rules, errors = load_rules(a.rules)
    log_errors = []
    events = load_logs(a.logs, errors=log_errors)
    results = run(rules, events)

    rows = []
    for res in results:
        r = res["rule"]
        rows.append({"rule": r.title, "id": r.id, "level": r.level,
                     "matches": len(res["hits"]), "fires": bool(res["hits"]),
                     "events": [ref for ref, _ in res["hits"]]})

    print(f"{len(rules)} rules, {len(events)} events, {len(errors) + len(log_errors)} load errors\n")
    for res, row in zip(results, rows):
        mark = "FIRES " if row["fires"] else "SILENT"
        print(f"[{mark}] {row['rule']} ({row['level']}) - {row['matches']} match(es)")
        for ref, ev in res["hits"][:a.preview]:
            print(f"    {ref}: {json.dumps(ev)[:150]}")
    for f, e in errors:
        print(f"[ERROR ] {f}: {e}")
    for loc, e in log_errors:
        print(f"[ERROR ] {loc}: {e}")
    silent = [r["rule"] for r in rows if not r["fires"]]
    print(f"\nNever fired: {', '.join(silent) if silent else 'none'}")

    if a.json_out:
        with open(a.json_out, "w") as f:
            json.dump({"rules": rows, "errors": errors, "log_errors": log_errors, "never_fired": silent}, f, indent=2)
    if a.csv_out:
        with open(a.csv_out, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["rule", "id", "level", "matches", "fires", "events"])
            for r in rows:
                w.writerow([r["rule"], r["id"], r["level"], r["matches"], r["fires"], ";".join(r["events"])])
    return 1 if (errors or log_errors or (a.fail_on_silent and silent)) else 0


if __name__ == "__main__":
    sys.exit(main())
