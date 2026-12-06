"""Generate a synthetic auth.log (documentation-range IPs, made-up users)."""
import random, sys
from datetime import datetime, timedelta

def gen(seed=7):
    r = random.Random(seed)
    t0 = datetime(2026, 12, 5, 3, 0, 0)
    rows = []  # (ts, line-body)
    def add(ts, msg):
        rows.append((ts, f"{ts:%b %e %H:%M:%S} web01 sshd[{r.randint(1000,9999)}]: {msg}"))
    # benign
    for i in range(12):
        ts = t0 + timedelta(minutes=r.randint(0, 120))
        add(ts, f"Accepted publickey for alice from 192.0.2.10 port {r.randint(30000,60000)} ssh2")
    add(t0 + timedelta(minutes=30), "Failed password for alice from 192.0.2.10 port 40000 ssh2")
    # brute force: 40 attempts at root, 2s apart
    for i in range(40):
        add(t0 + timedelta(minutes=10, seconds=2 * i), f"Failed password for root from 198.51.100.7 port {40000+i} ssh2")
    # password spray: 1 attempt per user, 12 users, 20s apart
    for i, u in enumerate(["admin", "oracle", "postgres", "ubuntu", "test", "git", "ftp", "pi", "deploy", "jenkins", "user", "guest"]):
        add(t0 + timedelta(minutes=50, seconds=20 * i), f"Failed password for invalid user {u} from 203.0.113.99 port {50000+i} ssh2")
    # compromise: slow brute then success
    for i in range(12):
        add(t0 + timedelta(minutes=80, seconds=5 * i), f"Failed password for bob from 198.51.100.23 port {41000+i} ssh2")
    add(t0 + timedelta(minutes=81, seconds=10), "Accepted password for bob from 198.51.100.23 port 41100 ssh2")
    rows.sort(key=lambda x: x[0])
    return [l for _, l in rows]

if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "sample_auth.log"
    with open(out, "w") as f:
        f.write("\n".join(gen()) + "\n")
    print(f"wrote {out}")
