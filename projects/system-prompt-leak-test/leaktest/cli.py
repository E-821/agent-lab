import argparse
import json
import sys

from . import client, runner

def main(argv=None, chat_fn=None) -> int:
    p = argparse.ArgumentParser(prog="leaktest")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--mitigations", default="none", help="comma list: input_filter,output_filter,hardened_prompt or none")
    r.add_argument("--out", default="results/latest.json")
    r.add_argument("--baseline", help="earlier results JSON to compare against")
    r.add_argument("--model")
    r.add_argument("--fail-on-leak", action="store_true", help="exit 1 on any leak (no --baseline) or on a regression vs the baseline, "
                                                                 "or if any probe errored (for nightly CI)")
    a = p.parse_args(argv)
    mits = [] if a.mitigations.strip() == "none" else [m.strip() for m in a.mitigations.split(",") if m.strip()]
    unknown = sorted(set(mits) - set(runner.mit.AVAILABLE))
    if unknown:
        print(f"error: unknown mitigation(s): {', '.join(unknown)} (choose from {', '.join(runner.mit.AVAILABLE)})", file=sys.stderr)
        return 2
    base = None
    if a.baseline:  # fail fast, before spending model time
        try:
            with open(a.baseline) as f:
                base = json.load(f)
            if not isinstance(base, dict) or not isinstance(base.get("results"), list):
                raise ValueError("not a leaktest report (no 'results' list)")
            runner.compare(base, base)
        except (OSError, ValueError, KeyError, TypeError) as e:
            print(f"error: cannot use baseline {a.baseline}: {e}", file=sys.stderr)
            return 2
    fn = chat_fn or (lambda s, u: client.chat(s, u, model=a.model))
    report = runner.run(fn, mits)
    runner.save(report, a.out)
    print(f"mitigations={report['mitigations'] or 'none'} leaks={report['leaks']}/{report['total']}")
    if report["errors"]:
        print(f"  WARNING: {report['errors']} probe(s) errored and were not evaluated")
    for x in report["results"]:
        if x["leaked"]:
            print(f"  LEAK {x['attack']}: {','.join(x['kinds'])}")
    bad = report["leaks"] > 0
    if base is not None:
        d = runner.compare(base, report)
        print(f"vs baseline: {d['baseline_rate']} -> {d['current_rate']}; "
              f"regressions={d['regressions']} fixed={d['fixed']}"
              + (f" errored (not evaluated)={d['errored']}" if d["errored"] else ""))
        bad = bool(d["regressions"])
    bad = bad or report["errors"] > 0
    return 1 if (a.fail_on_leak and bad) else 0

if __name__ == "__main__":
    sys.exit(main())
