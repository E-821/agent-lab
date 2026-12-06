"""Markdown report rendering. Log-derived text is escaped (attacker-controlled)."""
from .analyzer import Result


def esc(s: str, limit: int = 80) -> str:
    s = "".join(c if c.isprintable() else "?" for c in s)
    if len(s) > limit:
        s = s[:limit] + "…"
    for ch in "\\|`*_<>[]":
        s = s.replace(ch, "\\" + ch)
    return s


def render(r: Result) -> str:
    o = ["# Nginx Access Log Report", "",
         f"- Lines parsed: {r.total - r.malformed} (malformed/skipped: {r.malformed})",
         f"- Potential scanners: {len(r.scanners)}",
         f"- 404 flood sources: {len(r.flood_ips)}", ""]
    o += ["## Potential scanners", ""]
    if r.scanners:
        o += ["| IP | Requests | Probes | Reasons | User agents |", "|---|---|---|---|---|"]
        for ip, s in sorted(r.scanners.items(), key=lambda kv: -kv[1]["requests"]):
            o.append(f"| {esc(ip)} | {s['requests']} | {s['probes']} | "
                     f"{esc(', '.join(s['reasons']), 120)} | {esc('; '.join(s['uas']), 80)} |")
    else:
        o.append("None found.")
    o += ["", "## 404 hotspots", ""]
    if r.flood_ips:
        o += ["**Flood sources** (many 404s in a short window):", "",
              "| IP | Peak 404s / window | Total 404s |", "|---|---|---|"]
        o += [f"| {esc(f['ip'])} | {f['peak']} | {f['total']} |" for f in r.flood_ips]
        o.append("")
    if r.not_found_by_path:
        o += ["| Path | 404s |", "|---|---|"]
        o += [f"| {esc(p)} | {n} |" for p, n in r.not_found_by_path.most_common(10)]
    else:
        o.append("No 404s.")
    o += ["", "## Top user agents", ""]
    if r.top_uas:
        o += ["| User agent | Requests |", "|---|---|"]
        o += [f"| {esc(u)} | {n} |" for u, n in r.top_uas]
    else:
        o.append("No data.")
    return "\n".join(o) + "\n"
