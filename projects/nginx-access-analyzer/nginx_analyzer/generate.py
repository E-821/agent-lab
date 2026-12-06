"""Generate a synthetic access log (documentation IPs, deterministic)."""
import random
import sys
from datetime import datetime, timedelta, timezone

BROWSER = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36"


def line(ip, t, path, status, ua, method="GET"):
    return (f'{ip} - - [{t:%d/%b/%Y:%H:%M:%S %z}] "{method} {path} HTTP/1.1" '
            f'{status} {random.randint(150, 5000)} "-" "{ua}"')


def generate(n_normal=200, seed=1):
    random.seed(seed)
    t0 = datetime(2026, 12, 5, 10, 0, 0, tzinfo=timezone.utc)
    out = []
    for i in range(n_normal):
        ip = f"198.51.100.{random.randint(1, 30)}"
        p = random.choice(["/", "/index.html", "/about", "/api/items", "/missing.png"])
        out.append(line(ip, t0 + timedelta(seconds=i * 5), p, 404 if p == "/missing.png" else 200, BROWSER))
    for i in range(80):  # gobuster-style 404 flood
        out.append(line("203.0.113.7", t0 + timedelta(seconds=300 + i // 4), f"/admin{i}.php", 404, "gobuster/3.6"))
    for i, p in enumerate(["/.env", "/.git/config", "/wp-login.php", "/api/items?id=1%27"]):
        out.append(line("203.0.113.9", t0 + timedelta(seconds=400 + i), p, 404 if i < 3 else 500, "sqlmap/1.7"))
    out.append(line("192.0.2.50", t0 + timedelta(seconds=500), "/", 200, "-"))
    out.append("this is not a valid log line")
    out.sort(key=lambda s: s[s.find("[") :] if s.startswith(("1", "2")) else "~")
    return out


if __name__ == "__main__":
    with open(sys.argv[1], "w") as f:
        f.write("\n".join(generate()) + "\n")
