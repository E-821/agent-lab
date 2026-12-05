import argparse
import json
import sys

from .detect import analyze, load_log


def table(res):
    # column widths follow the data, so IPv6 addresses / long hostnames stay aligned
    ws = max([3] + [len(r["src"]) for r in res]) + 2
    wd = max([3] + [len(r["dst"]) for r in res]) + 2
    wp = max([4] + [len(r["dport"]) for r in res]) + 2
    hdr = f"{'SRC':<{ws}}{'DST':<{wd}}{'PORT':<{wp}}{'N':>4}{'PERIOD':>9}{'CV':>7}{'MAD':>7}{'SCORE':>7}  FLAG"
    lines = [hdr, "-" * len(hdr)]
    for r in res:
        lines.append(f"{r['src']:<{ws}}{r['dst']:<{wd}}{r['dport']:<{wp}}{r['events']:>4}{r['period_s']:>9}"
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
    p.add_argument("--max-cv", type=float, default=0.25, help="flag if CV <= this ...")
    p.add_argument("--max-mad-ratio", type=float, default=0.2, help="... or if MAD/median <= this")
    p.add_argument("--min-period", type=float, default=1.0,
                   help="seconds; events closer than this are one check-in, shorter periods are ignored")
    p.add_argument("--json-out", default="candidates.json")
    p.add_argument("--plot")
    a = p.parse_args(argv)
    try:
        rows, bad = load_log(a.log)
    except (OSError, ValueError, UnicodeDecodeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    res = analyze(rows, min_events=a.min_events, max_cv=a.max_cv, min_period=a.min_period,
                  max_mad_ratio=a.max_mad_ratio)
    cands = [r for r in res if r["flagged"]]
    try:
        with open(a.json_out, "w", encoding="utf-8") as f:
            json.dump(cands, f, indent=2)
    except OSError as e:
        print(f"error: cannot write {a.json_out}: {e}", file=sys.stderr)
        return 2
    print(table(res))
    print(f"\n{len(rows)} rows ({bad} malformed skipped), {len(res)} flows analysed, "
          f"{len(cands)} candidate beacon(s) -> {a.json_out}")
    if a.plot:
        plot(res, a.plot)
    return 0


if __name__ == "__main__":
    sys.exit(main())
