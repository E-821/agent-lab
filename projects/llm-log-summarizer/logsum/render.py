from collections import Counter
from .classify import LEVELS


def _cell(s):
    return s.replace("|", "\\|").replace("`", "'")


def render(rows, title="Daily Log Triage Summary"):
    counts = Counter(r[1] for r in rows)
    out = [f"# {title}", "", f"**{len(rows)} events** — " +
           ", ".join(f"{l}: {counts.get(l, 0)}" for l in reversed(LEVELS)), ""]
    for lvl in reversed(LEVELS):
        sel = [r for r in rows if r[1] == lvl]
        if not sel:
            continue
        out += [f"## {lvl} ({len(sel)})", "", "| Time | Host | Process | Evidence | Src |",
                "|---|---|---|---|---|"]
        for e, _, ev, src in sel:
            out.append(f"| {_cell(e.timestamp or '?')} | {_cell(e.host or '?')} | "
                       f"{_cell(e.process or '?')} | `{_cell(ev)}` | {src} |")
        out.append("")
    return "\n".join(out)
