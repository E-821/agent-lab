"""Flag DNS queries that look like tunneling using entropy, length and label count."""
import argparse, csv, json, math, sys
from collections import Counter, defaultdict
from dataclasses import dataclass


@dataclass
class Thresholds:
    entropy: float = 3.5      # Shannon bits/char of the subdomain part
    length: int = 60          # total qname length
    subdomains: int = 4       # labels left of the registered domain
    min_entropy_len: int = 16  # skip entropy test on short strings (too noisy)


def shannon(s):
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def split_name(qname):
    """Return (subdomain_labels, base_domain). Naive: last two labels are the base."""
    labels = [l for l in qname.strip().strip(".").lower().split(".") if l]
    if len(labels) <= 2:
        return [], ".".join(labels)
    return labels[:-2], ".".join(labels[-2:])


def analyze(qname, th):
    subs, base = split_name(qname)
    sub_str = "".join(subs)
    if not subs:
        # Name is <=2 labels (e.g. "<payload>.com"): the leftmost label is attacker-controlled
        # too, so evaluate it rather than an empty string.
        labels = [l for l in qname.strip().strip(".").lower().split(".") if l]
        sub_str = labels[0] if labels else ""
    m = {"entropy": round(shannon(sub_str), 3), "length": len(qname.strip(".")),
         "subdomains": len(subs)}
    reasons = []
    if len(sub_str) >= th.min_entropy_len and m["entropy"] > th.entropy:
        reasons.append("high_entropy")
    if m["length"] > th.length:
        reasons.append("long_query")
    if m["subdomains"] > th.subdomains:
        reasons.append("many_subdomains")
    return m, reasons, base


def detect(rows, th=None):
    th = th or Thresholds()
    flagged, per_domain = [], defaultdict(int)
    for r in rows:
        q = (r.get("qname") or "").strip()
        if not q:
            continue
        m, reasons, base = analyze(q, th)
        if reasons:
            per_domain[base] += 1
            flagged.append({**{k: r.get(k) for k in ("timestamp", "client", "qname", "qtype")},
                            "metrics": m, "reasons": reasons})
    return flagged, per_domain


def read_csv(path):
    """Read rows; tolerate a UTF-8 BOM and header case/whitespace; fail loudly without qname."""
    with open(path, newline="", encoding="utf-8-sig") as f:
        rd = csv.DictReader(f)
        if rd.fieldnames:
            rd.fieldnames = [(n or "").strip().lower() for n in rd.fieldnames]
        if not rd.fieldnames or "qname" not in rd.fieldnames:
            raise ValueError(f"{path}: no 'qname' column found (header: {rd.fieldnames})")
        return list(rd)


def count_valid(rows):
    return sum(1 for r in rows if (r.get("qname") or "").strip())


def summary_table(total, flagged, per_domain):
    lines = ["metric                value", "-" * 30,
             f"{'queries':<20}  {total}", f"{'flagged':<20}  {len(flagged)}",
             f"{'flag rate':<20}  {len(flagged) / total:.1%}" if total else "flag rate  n/a"]
    for d, c in sorted(per_domain.items(), key=lambda x: -x[1])[:5]:
        lines.append(f"top: {d:<15}  {c}")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description="DNS tunneling detector (log files only)")
    ap.add_argument("csv"); ap.add_argument("--out", help="write flagged JSON here")
    d = Thresholds()
    ap.add_argument("--entropy", type=float, default=d.entropy)
    ap.add_argument("--length", type=int, default=d.length)
    ap.add_argument("--subdomains", type=int, default=d.subdomains)
    ap.add_argument("--min-entropy-len", type=int, default=d.min_entropy_len,
                    help="minimum subdomain text length before the entropy test applies")
    a = ap.parse_args(argv)
    try:
        rows = read_csv(a.csv)
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    flagged, per_domain = detect(rows, Thresholds(a.entropy, a.length, a.subdomains,
                                                  a.min_entropy_len))
    js = json.dumps(flagged, indent=2)
    if a.out:
        with open(a.out, "w") as f:
            f.write(js)
    else:
        print(js)
    print(summary_table(count_valid(rows), flagged, per_domain), file=sys.stderr if not a.out else sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
