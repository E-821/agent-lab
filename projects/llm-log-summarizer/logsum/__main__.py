import argparse
import sys
from .parser import parse_lines
from .classify import classify, call_ollama
from .render import render


def _positive_int(text):
    n = int(text)
    if n < 1:
        raise argparse.ArgumentTypeError("--batch must be >= 1")
    return n


def _die(msg):
    print(f"logsum: error: {msg}", file=sys.stderr)
    raise SystemExit(2)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="logsum", description="LLM syslog triage summarizer")
    ap.add_argument("logfile")
    ap.add_argument("--offline", action="store_true", help="rule-based only, no model")
    ap.add_argument("--out", help="write Markdown here (default stdout)")
    ap.add_argument("--batch", type=_positive_int, default=25, help="events per model call (>=1)")
    a = ap.parse_args(argv)
    try:
        with open(a.logfile, errors="replace") as f:
            events = list(parse_lines(f))
    except OSError as exc:
        _die(f"cannot read {a.logfile}: {exc.strerror or exc}")
    rows = classify(events, None if a.offline else call_ollama, a.batch)
    md = render(rows)
    if a.out:
        try:
            with open(a.out, "w") as f:
                f.write(md)
        except OSError as exc:
            _die(f"cannot write {a.out}: {exc.strerror or exc}")
    else:
        sys.stdout.write(md + "\n")


if __name__ == "__main__":
    main()
