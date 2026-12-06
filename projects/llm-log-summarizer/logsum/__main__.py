import argparse
import sys
from .parser import parse_lines
from .classify import classify, call_ollama
from .render import render


def main(argv=None):
    ap = argparse.ArgumentParser(prog="logsum", description="LLM syslog triage summarizer")
    ap.add_argument("logfile")
    ap.add_argument("--offline", action="store_true", help="rule-based only, no model")
    ap.add_argument("--out", help="write Markdown here (default stdout)")
    ap.add_argument("--batch", type=int, default=25)
    a = ap.parse_args(argv)
    with open(a.logfile, errors="replace") as f:
        events = list(parse_lines(f))
    rows = classify(events, None if a.offline else call_ollama, a.batch)
    md = render(rows)
    if a.out:
        open(a.out, "w").write(md)
    else:
        sys.stdout.write(md + "\n")


if __name__ == "__main__":
    main()
