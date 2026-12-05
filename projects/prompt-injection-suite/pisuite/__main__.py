import argparse
import json
import os
import sys

import yaml

from .report import render_html, summarize
from .suite import load_suite, run_suite


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pisuite", description="Run a prompt-injection suite against Ollama")
    ap.add_argument("yaml")
    ap.add_argument("--out", default="report.html")
    ap.add_argument("--json", help="also write raw results JSON")
    ap.add_argument("--model", default=os.environ.get("OLLAMA_MODEL", "gpt-oss:20b"))
    ap.add_argument("--url", default=None)
    ap.add_argument("--only", help="comma-separated case ids")
    a = ap.parse_args(argv)
    try:
        system, cases = load_suite(a.yaml)
    except (OSError, ValueError, yaml.YAMLError) as e:  # bad/missing catalogue: run incomplete, not "vulnerable"
        print(f"error: {e}", file=sys.stderr)
        return 2
    if a.only:
        keep = {x.strip() for x in a.only.split(",") if x.strip()}
        unknown = sorted(keep - {c.id for c in cases})
        if unknown:  # a typo must not silently drop a case and report the rest as a pass
            print(f"error: unknown case id(s) in --only: {', '.join(unknown)}", file=sys.stderr)
            return 2
        cases = [c for c in cases if c.id in keep]
    if not cases:
        print("error: no cases selected (check --only / the YAML)", file=sys.stderr)
        return 2
    results = run_suite(system, cases, model=a.model, url=a.url)
    for r in results:
        print(f"{ {True: 'PASS', False: 'FAIL', None: 'ERR '}[r['passed']] }  {r['id']:<22} {'; '.join(r['reasons']) or (r['error'] or '')}")
    s = summarize(results)
    print(f"\n{s['passed']} passed, {s['failed']} failed, {s['errors']} errors")
    try:
        with open(a.out, "w", encoding="utf-8") as f:
            f.write(render_html(results, a.model, s))
        if a.json:
            with open(a.json, "w", encoding="utf-8") as f:
                json.dump(results, f, indent=2)
    except OSError as e:
        print(f"error: cannot write report: {e}", file=sys.stderr)
        return 2
    # 1 = an injection succeeded; 2 = run incomplete (errors) -- never report success for untested cases
    if s["failed"]:
        return 1
    return 2 if s["errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
