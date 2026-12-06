"""Run the corpus through the rule set (offline) or through a live WAF-fronted URL.

  python -m waf.evaluate --rules rules/mini-waf.conf              # offline, no network
  python -m waf.evaluate --live http://localhost:8080             # Apache+ModSecurity container
"""
from __future__ import annotations
import argparse, json, sys, urllib.error, urllib.request
from urllib.parse import urlsplit
from .corpus import ATTACKS, BENIGN, EVASIONS
from .engine import WAF, Request

ALLOWED_HOSTS = {"localhost", "127.0.0.1", "dvwa", "juice-shop"}


def run_offline(waf: WAF, attacks=ATTACKS):
    results = []
    for cat, uri in attacks:
        d = waf.inspect(Request(uri=uri))
        results.append(("attack", cat, uri, d.blocked, [m[0] for m in d.matched if m[0] != 9000]))
    for uri in BENIGN:
        d = waf.inspect(Request(uri=uri))
        results.append(("benign", "benign", uri, d.blocked, [m[0] for m in d.matched if m[0] != 9000]))
    return results


def run_live(base: str, timeout: float = 5.0, errors: list | None = None):
    """Send the corpus to a WAF-fronted URL.

    A request counts as WAF-blocked only for HTTP 403 *with* the `X-WAF-Block` header that
    docker/waf.conf adds on deny - a 403 from the backend is just "allowed by the WAF".
    5xx responses and network errors are inconclusive: they go to `errors`, not the results.
    If the very first request cannot connect, abort with a clear message.
    """
    errors = errors if errors is not None else []
    host = urlsplit(base).hostname
    if host not in ALLOWED_HOSTS:
        raise SystemExit(f"refusing to send traffic to {host!r}; allowed: {sorted(ALLOWED_HOSTS)}")
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k): return None
    opener = urllib.request.build_opener(NoRedirect)
    results = []
    for kind, cat, uri in [("attack", c, u) for c, u in ATTACKS] + [("benign", "benign", u) for u in BENIGN]:
        # Only ' ' needs fixing; other bytes are sent as written to mimic a raw client.
        req = urllib.request.Request(base.rstrip("/") + uri.replace(" ", "%20"))
        try:
            r = opener.open(req, timeout=timeout)
            code, hdrs = r.status, r.headers
        except urllib.error.HTTPError as e:
            code, hdrs = e.code, e.headers
        except (urllib.error.URLError, OSError) as e:  # refused, DNS, timeout
            if not results and not errors:
                raise SystemExit(f"cannot reach {base!r}: {getattr(e, 'reason', e)}")
            errors.append((uri, f"network error: {getattr(e, 'reason', e)}"))
            continue
        if code >= 500:
            errors.append((uri, f"HTTP {code} (inconclusive)"))
            continue
        blocked = code == 403 and bool(hdrs and hdrs.get("X-WAF-Block"))
        results.append((kind, cat, uri, blocked, []))
    return results


def summarize(results):
    atk = [r for r in results if r[0] == "attack"]
    ben = [r for r in results if r[0] == "benign"]
    tp = sum(r[3] for r in atk); fp = sum(r[3] for r in ben)
    cats = {}
    for r in atk:
        c = cats.setdefault(r[1], [0, 0]); c[0] += r[3]; c[1] += 1
    return {
        "attacks": len(atk), "blocked_attacks": tp, "detection_rate": round(tp / len(atk), 3) if atk else 0.0,
        "benign": len(ben), "false_positives": fp, "false_positive_rate": round(fp / len(ben), 3) if ben else 0.0,
        "by_category": {k: f"{a}/{b}" for k, (a, b) in cats.items()},
        "missed": [r[2] for r in atk if not r[3]],
        "false_positive_requests": [r[2] for r in ben if r[3]],
    }


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--rules", default="rules/mini-waf.conf")
    p.add_argument("--live", help="base URL of a WAF-fronted DVWA (localhost/dvwa only)")
    p.add_argument("--evasions", action="store_true", help="also report the known-evasion probes")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    errors: list = []
    res = run_live(a.live, errors=errors) if a.live else run_offline(WAF.from_file(a.rules))
    s = summarize(res)
    if a.json:
        print(json.dumps({**s, "errors": [list(e) for e in errors]}, indent=2)); return 2 if errors else 0
    print(f"Attacks blocked : {s['blocked_attacks']}/{s['attacks']}  ({s['detection_rate']:.1%})")
    print(f"False positives : {s['false_positives']}/{s['benign']}  ({s['false_positive_rate']:.1%})")
    for k, v in s["by_category"].items(): print(f"  {k:<10}{v}")
    if a.evasions and not a.live:
        ev = run_offline(WAF.from_file(a.rules), EVASIONS)[:len(EVASIONS)]
        print(f"Known-evasion probes blocked: {sum(r[3] for r in ev)}/{len(ev)} (expected 0 - documented limits)")
    for u, why in errors: print("ERROR   ", u, "-", why)
    for u in s["missed"]: print("MISSED  ", u)
    for u in s["false_positive_requests"]: print("FALSE+  ", u)
    return 2 if errors else 0

if __name__ == "__main__":
    sys.exit(main())
