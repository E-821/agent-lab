"""Synthetic connection-log generator for demos/tests (no real data)."""
import csv
import random
import sys


def generate(path, seed=7):
    rnd = random.Random(seed)
    rows = []
    # beacon: 60s period, ~10% jitter, from one host to a documentation-range IP
    t = 1_700_000_000.0
    for _ in range(60):
        rows.append((t, "10.0.0.5", "203.0.113.9", 443, 300 + rnd.randint(0, 20)))
        t += 60 * rnd.uniform(0.9, 1.1)
    # beacon with missed check-ins (robust stat should still catch)
    t = 1_700_000_000.0
    for i in range(40):
        if i % 7 != 3:
            rows.append((t, "10.0.0.8", "198.51.100.4", 8080, 120))
        t += 30
    # human-like browsing: bursty random timing
    for host in ("10.0.0.11", "10.0.0.12"):
        t = 1_700_000_000.0
        for _ in range(80):
            t += rnd.expovariate(1 / 45)
            rows.append((t, host, "192.0.2.%d" % rnd.randint(1, 5), 443, rnd.randint(500, 50000)))
    rows.sort()
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["ts", "src", "dst", "dport", "bytes"])
        w.writerows(rows)


if __name__ == "__main__":
    generate(sys.argv[1] if len(sys.argv) > 1 else "sample.csv")
