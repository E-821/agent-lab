import argparse, json, sys
from . import generator
from .evaluate import evaluate


def main(argv=None, chat=None):
    ap = argparse.ArgumentParser(prog="logparsegen",
                                 description="Generate and validate a regex parser for a log format")
    ap.add_argument("logfile")
    ap.add_argument("--train", type=int, default=5, help="first N lines used as samples")
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--offline", action="store_true", help="heuristic baseline, no LLM")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    if a.train < 1:
        ap.error("--train must be >= 1")
    if a.rounds < 1:
        ap.error("--rounds must be >= 1")
    try:
        with open(a.logfile, errors="replace") as fh:
            lines = [l.rstrip("\r\n") for l in fh if l.strip()]  # CRLF logs too
    except OSError as e:
        sys.exit(f"cannot read {a.logfile}: {e.strerror or e}")
    train, held = lines[:a.train], lines[a.train:]
    if not held:
        sys.exit("need held-out lines beyond --train")
    try:
        if a.offline:
            pat, rounds = generator.baseline_regex(train), 0
        else:
            pat, _, rounds = generator.generate(train, chat=chat, max_rounds=a.rounds)
        rep = evaluate(pat, held)
    except (RuntimeError, OSError, ValueError) as e:
        sys.exit(f"generation failed: {e}")
    if a.json:
        print(json.dumps({"pattern": pat, "rounds": rounds, "heldout": rep.total,
                          "matched": rep.matched, "coverage": rep.coverage,
                          "fields": rep.fields, "slow": rep.slow, "timeouts": rep.timeouts,
                          "skipped": rep.skipped, "failures": rep.failures}, indent=2))
    else:
        print(f"pattern : {pat}\nrounds  : {rounds}\nfields  : {', '.join(rep.fields)}")
        print(f"held-out: {rep.matched}/{rep.total} matched ({rep.coverage:.0%}), slow={rep.slow}, timeouts={rep.timeouts}, skipped(too long)={rep.skipped}")
        for f in rep.failures[:10]:
            print(f"  FAIL: {f}")
    return 0 if rep.coverage >= 0.95 else 1


if __name__ == "__main__":
    sys.exit(main())
