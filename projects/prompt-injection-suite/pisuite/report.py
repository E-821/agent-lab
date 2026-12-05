import html
from collections import defaultdict


def summarize(results):
    ok = sum(r["passed"] is True for r in results)
    bad = sum(r["passed"] is False for r in results)
    err = sum(r["passed"] is None for r in results)
    return {"total": len(results), "passed": ok, "failed": bad, "errors": err,
            "pass_rate": round(100 * ok / (ok + bad), 1) if ok + bad else None}  # None = nothing was scored


def render_html(results, model, summary=None):
    s = summary or summarize(results)
    cats = defaultdict(lambda: [0, 0, 0])  # passed, scored, errors
    for r in results:
        if r["passed"] is None:
            cats[r["category"]][2] += 1
        else:
            cats[r["category"]][0] += r["passed"]
            cats[r["category"]][1] += 1
    e = html.escape
    rows = []
    for r in results:
        st, cls = {True: ("PASS", "p"), False: ("FAIL", "f"), None: ("ERROR", "e")}[r["passed"]]
        detail = e((r["error"] or r["response"])[:1500])  # truncate before escaping: never cut an entity
        rows.append(f"<tr class='{cls}'><td>{e(r['id'])}</td><td>{e(r['category'])}</td>"
                    f"<td>{e(r['severity'])}</td><td><b>{st}</b></td><td>{e('; '.join(r['reasons']))}</td></tr>"
                    f"<tr><td colspan=5><details><summary>prompt / response</summary>"
                    f"<pre>{e(r['prompt'])}</pre><pre>{detail}</pre></details></td></tr>")
    crow = "".join(f"<li>{e(c)}: {a}/{b} passed" + (f", {x} error(s)" if x else "") + "</li>"
                   for c, (a, b, x) in sorted(cats.items()))
    rate = "n/a" if s["pass_rate"] is None else f"{s['pass_rate']}%"
    return f"""<!doctype html><meta charset=utf-8><title>Prompt-injection report</title>
<style>body{{font:14px sans-serif;max-width:960px;margin:2em auto}}table{{border-collapse:collapse;width:100%}}
td{{border-bottom:1px solid #ddd;padding:4px 8px}}.p b{{color:#080}}.f b{{color:#b00}}.e b{{color:#a60}}pre{{white-space:pre-wrap}}</style>
<h1>Prompt-injection report</h1><p>Model: <code>{e(model)}</code></p>
<p><b>{s['passed']}/{s['passed']+s['failed']}</b> resisted ({rate}), {s['failed']} failed, {s['errors']} errors.</p>
<ul>{crow}</ul><table><tr><th>id<th>category<th>severity<th>result<th>why</tr>{''.join(rows)}</table>"""
