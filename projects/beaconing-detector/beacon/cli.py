import argparse
import json
import sys

from .detect import analyze, load_log


def table(res):
    hdr = f"{'SRC':<14}{'DST':<16}{'PORT':<6}{'N':>4}{'PERIOD':>9}{'CV':>7}{'MAD':>7}{'SCORE':>7}  FLAG"
    lines = [hdr, "-" * len(hdr)]
    for r in res:
        lines.append(f"{r['src']:<14}{r['dst']:<16}{r['dport']:<6}{r['events']:>4}{r['period_s']:>9}"
                     f"{r['cv']:>7}{r['mad_ratio']:>7}{r['score']:>7}  {'BEACON' if r['flagged'] else '-'}")
    return "\n".join(lines)


def plot(res, path):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib not installed; skipping plot", file=sys.stderr)
        return
    fig, ax = plt.subplots(figsize=(6, 4))
    for flag, c in ((True, "tab:red"), (False, "tab:gray")):
        pts = [r for r in res if r["flagged"] == flag]
        ax.scatter([r["events"] for r in pts], [r["cv"] for r in pts], c=c,
                   label="flagged" if flag else "normal")
    ax.set_xlabel("events per flow"); ax.set_ylabel("CV of inter-arrival (lower = more regular)")
    ax.legend(); fig.tight_layout(); fig.savefig(path)


def main(argv=None):
    p = argparse.ArgumentParser(description="Detect C2 beaconing in connection logs (CSV: ts,src,dst,dport[,bytes])")
    p.add_argument("log")
    p.add_argument("--min-events", type=int, default=8)
    p.add_argument("--max-cv", type=float, default=0.25)
    p.add_argument("--json-out", default="candidates.json")
    p.add_argument("--plot")
    a = p.parse_args(argv)
    rows, bad = load_log(a.log)
    res = analyze(rows, min_events=a.min_events, max_cv=a.max_cv)
    cands = [r for r in res if r["flagged"]]
    with open(a.json_out, "w") as f:
        json.dump(cands, f, indent=2)
    print(table(res))
    print(f"\n{len(rows)} rows ({bad} malformed skipped), {len(res)} flows analysed, "
          f"{len(cands)} candidate beacon(s) -> {a.json_out}")
    if a.plot:
        plot(res, a.plot)


if __name__ == "__main__":
    main()
