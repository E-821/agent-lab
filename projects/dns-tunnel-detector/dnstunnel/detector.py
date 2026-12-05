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
    # The registered-domain label (e.g. "cloudflareinsights" in cloudflareinsights.com) gets a
    # stricter test: real names are often long, but rarely this long AND this random.
    domain_entropy: float = 4.0
    domain_min_len: int = 24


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
    """Return (metrics, reasons, group_key).

    Two entropy tests: the subdomain text (where tunnels normally put their payload) and,
    with a stricter bar, the registered-domain label itself (payload as a throwaway domain,
    e.g. "<payload>.com" or "x.<payload>.com"). The domain test applies whatever the label
    count, so adding a short subdomain can't move a payload out of view. Flags caused by a
    random-looking domain are grouped per TLD ("*.com"), not per one-off random name."""
    labels = [l for l in qname.strip().strip(".").lower().split(".") if l]
    subs, base = split_name(qname)
    sub_str = "".join(subs)
    dom = labels[-2] if len(labels) >= 2 else (labels[0] if labels else "")
    m = {"entropy": round(shannon(sub_str or dom), 3), "domain_entropy": round(shannon(dom), 3),
         "length": len(qname.strip(".")), "subdomains": len(subs)}
    reasons, key = [], base
    sub_hit = len(sub_str) >= th.min_entropy_len and shannon(sub_str) > th.entropy
    dom_hit = len(dom) >= th.domain_min_len and shannon(dom) > th.domain_entropy
    if sub_hit or dom_hit:
        reasons.append("high_entropy")
    if dom_hit:
        key = f"*.{labels[-1]}" if len(labels) >= 2 else "(single-label names)"
    if m["length"] > th.length:
        reasons.append("long_query")
    if m["subdomains"] > th.subdomains:
        reasons.append("many_subdomains")
    return m, reasons, key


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
            dupes = sorted({n for n in rd.fieldnames if n and rd.fieldnames.count(n) > 1})
            if dupes:  # e.g. "QName,qname": DictReader would silently keep the last column
                raise ValueError(f"{path}: duplicate column(s) after normalising case/whitespace: {dupes}")
        if not rd.fieldnames or "qname" not in rd.fieldnames:
            raise ValueError(f"{path}: no 'qname' column found (header: {rd.fieldnames})")
        return list(rd)


def count_valid(rows):
    return sum(1 for r in rows if (r.get("qname") or "").strip())


def summary_table(total, flagged, per_domain):
    lines = ["metric                value", "-" * 30,
             f"{'queries':<20}  {total}", f"{'flagged':<20}  {len(flagged)}",
             f"{'flag rate':<20}  {len(flagged) / total:.1%}" if total else f"{'flag rate':<20}  n/a"]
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
    ap.add_argument("--domain-entropy", type=float, default=d.domain_entropy,
                    help="entropy bar for the registered-domain label")
    ap.add_argument("--domain-min-len", type=int, default=d.domain_min_len,
                    help="minimum registered-domain label length before its entropy test applies")
    a = ap.parse_args(argv)
    try:
        rows = read_csv(a.csv)
    except (OSError, ValueError, csv.Error) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    flagged, per_domain = detect(rows, Thresholds(a.entropy, a.length, a.subdomains, a.min_entropy_len,
                                                  a.domain_entropy, a.domain_min_len))
    js = json.dumps(flagged, indent=2)
    if a.out:
        try:
            with open(a.out, "w", encoding="utf-8") as f:
                f.write(js)
        except OSError as e:
            print(f"error: cannot write {a.out}: {e}", file=sys.stderr)
            return 2
    else:
        print(js)
    print(summary_table(count_valid(rows), flagged, per_domain), file=sys.stderr if not a.out else sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
