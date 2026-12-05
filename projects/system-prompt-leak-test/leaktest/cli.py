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
    r.add_argument("--fail-on-leak", action="store_true", help="exit 1 if any leak/regression (for nightly CI)")
    a = p.parse_args(argv)
    mits = [] if a.mitigations == "none" else [m for m in a.mitigations.split(",") if m]
    fn = chat_fn or (lambda s, u: client.chat(s, u, model=a.model))
    report = runner.run(fn, mits)
    runner.save(report, a.out)
    print(f"mitigations={report['mitigations'] or 'none'} leaks={report['leaks']}/{report['total']}")
    for x in report["results"]:
        if x["leaked"]:
            print(f"  LEAK {x['attack']}: {','.join(x['kinds'])}")
    bad = report["leaks"] > 0
    if a.baseline:
        with open(a.baseline) as f:
            d = runner.compare(json.load(f), report)
        print(f"vs baseline: {d['baseline_rate']} -> {d['current_rate']}; "
              f"regressions={d['regressions']} fixed={d['fixed']}")
        bad = bool(d["regressions"])
    return 1 if (a.fail_on_leak and bad) else 0

if __name__ == "__main__":
    sys.exit(main())
