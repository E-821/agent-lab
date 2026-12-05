"""Generate synthetic benign and DNS-tunnel-like query logs (no real traffic)."""
import argparse, base64, csv, random

BENIGN = ["www.example.com", "mail.example.org", "api.github.example", "cdn.static.example.net",
          "login.corp.example", "update.vendor.example", "docs.example.com", "time.example.org"]
FIELDS = ["timestamp", "client", "qname", "qtype"]


def benign(rng, n):
    for _ in range(n):
        yield rng.choice(BENIGN), rng.choice(["A", "AAAA", "MX"])


def tunnel(rng, n, domain="t.evil-example.test"):
    for _ in range(n):
        raw = bytes(rng.randrange(256) for _ in range(rng.randint(30, 45)))
        enc = base64.b32encode(raw).decode().lower().rstrip("=")
        labels = [enc[i:i + 50] for i in range(0, len(enc), 50)]
        yield ".".join(labels + [domain]), "TXT"


def generate(n_benign=200, n_tunnel=20, seed=1):
    rng = random.Random(seed)
    rows = [(q, t, "10.0.0.5", 0) for q, t in benign(rng, n_benign)]
    rows += [(q, t, "10.0.0.99", 1) for q, t in tunnel(rng, n_tunnel)]
    rng.shuffle(rows)
    return [{"timestamp": 1700000000 + i, "client": c, "qname": q, "qtype": t, "label": l}
            for i, (q, t, c, l) in enumerate(rows)]


def write_csv(path, rows):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS + ["label"])
        w.writeheader(); w.writerows(rows)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("out"); ap.add_argument("--benign", type=int, default=200)
    ap.add_argument("--tunnel", type=int, default=20); ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    write_csv(a.out, generate(a.benign, a.tunnel, a.seed))
    print(f"wrote {a.out}")
