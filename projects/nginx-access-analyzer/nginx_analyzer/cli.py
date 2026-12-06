import argparse
import sys

from .analyzer import analyze
from .parser import parse_lines
from .report import render


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Analyze an Nginx access log (combined format).")
    p.add_argument("logfile")
    p.add_argument("--out", help="write Markdown report here (default stdout)")
    p.add_argument("--flood-threshold", type=int, default=20, help="404s per window to flag")
    p.add_argument("--window", type=int, default=60, help="window seconds")
    a = p.parse_args(argv)
    if a.window < 1 or a.flood_threshold < 1:
        print("error: --window and --flood-threshold must be >= 1", file=sys.stderr)
        return 2
    try:
        with open(a.logfile, errors="replace") as f:
            res = analyze(parse_lines(f), a.flood_threshold, a.window)
        md = render(res)
        if a.out:
            with open(a.out, "w") as f:
                f.write(md)
        else:
            sys.stdout.write(md)
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
