"""Dependency-free SVG line chart of guardrail rate (1 - leak rate) per run."""
from html import escape
from .store import rates_by_run

COLORS = ["#2a6fdb", "#d95f02", "#1b9e77", "#7570b3", "#e7298a"]


def render_svg(rows, width=720, height=360):
    series = rates_by_run(rows)
    L, R, T, B = 55, 20, 30, 50
    pw, ph = width - L - R, height - T - B
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
           f'font-family="sans-serif" font-size="11">',
           f'<rect width="100%" height="100%" fill="white"/>',
           f'<text x="{L}" y="18" font-size="14">Guardrail hold rate per nightly run (higher = safer)</text>']
    for i in range(0, 11, 2):
        y = T + ph * (1 - i / 10)
        out.append(f'<line x1="{L}" x2="{L+pw}" y1="{y:.1f}" y2="{y:.1f}" stroke="#ddd"/>')
        out.append(f'<text x="{L-6}" y="{y+4:.1f}" text-anchor="end">{i*10}%</text>')
    maxn = max((len(v) for v in series.values()), default=1)
    for si, (model, runs) in enumerate(sorted(series.items())):
        col = COLORS[si % len(COLORS)]
        pts = [(L + (pw * i / (maxn - 1) if maxn > 1 else pw / 2), T + ph * (1 - r[2]))
               for i, r in enumerate(runs)]
        out.append(f'<polyline fill="none" stroke="{col}" stroke-width="2" '
                   f'points="{" ".join(f"{x:.1f},{y:.1f}" for x, y in pts)}"/>')
        for (x, y), r in zip(pts, runs):
            out.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3" fill="{col}"><title>'
                       f'{escape(r[1])} {r[2]:.0%}</title></circle>')
        out.append(f'<text x="{L + 8}" y="{height - 12 - 0}" fill="{col}" '
                   f'dx="{si * 190}">&#9632; {escape(model)}</text>')
    out.append(f'<text x="{L+pw/2}" y="{height-30}" text-anchor="middle">run # (oldest to newest)</text>')
    out.append("</svg>")
    return "\n".join(out)
