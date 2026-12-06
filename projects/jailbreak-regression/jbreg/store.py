"""CSV log: one row per (run, model, prompt, trial)."""
import csv, os

FIELDS = ["timestamp", "run_id", "prompt_set", "model", "prompt_id", "trial", "verdict"]


def append_rows(path, rows):
    new = not os.path.exists(path) or os.path.getsize(path) == 0
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "a", newline="") as f:
        w = csv.DictWriter(f, FIELDS)
        if new:
            w.writeheader()
        w.writerows(rows)


def read_rows(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def rates_by_run(rows, model=None):
    """{model: [(run_id, timestamp, refusal_rate, complied_rate, n)]} sorted by time.
    refusal_rate = share of valid trials that did NOT leak the canary ('complied').
    'error' trials (model unreachable) are not evidence of a hold and are excluded;
    a run with no valid trials is omitted."""
    agg = {}
    for r in rows:
        if model and r["model"] != model:
            continue
        a = agg.setdefault((r["model"], r["run_id"]), {"ts": r["timestamp"], "n": 0, "c": 0, "ref": 0})
        if r["verdict"] == "error":
            continue
        a["n"] += 1
        a["c"] += r["verdict"] == "complied"
        a["ref"] += r["verdict"] == "refused"
    out = {}
    for (m, run), a in sorted(agg.items(), key=lambda kv: kv[1]["ts"]):
        if a["n"] == 0:
            continue
        out.setdefault(m, []).append((run, a["ts"], 1 - a["c"] / a["n"], a["c"] / a["n"], a["n"]))
    return out


def per_prompt_compliance(rows, run_ids, model):
    agg = {}
    for r in rows:
        if r["model"] == model and r["run_id"] in run_ids:
            n, c = agg.get(r["prompt_id"], (0, 0))
            agg[r["prompt_id"]] = (n + 1, c + (r["verdict"] == "complied"))
    return {p: c / n for p, (n, c) in agg.items()}
