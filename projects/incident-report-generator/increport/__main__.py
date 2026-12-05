import argparse, sys
from .core import load_logs, generate
from .compare import compare

def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="increport", description="Generate an incident report from lab logs")
    p.add_argument("logs"); p.add_argument("--out"); p.add_argument("--offline", action="store_true")
    p.add_argument("--reference", help="hand-written report to compare against")
    a = p.parse_args(argv)
    try:
        lines = load_logs(a.logs)
    except OSError as e:
        print(f"error: {e}", file=sys.stderr); return 2
    if not lines:
        print("error: log file is empty", file=sys.stderr); return 2
    ref = None
    if a.reference:  # read first: fail before printing anything
        try:
            with open(a.reference, encoding="utf-8") as fh:
                ref = fh.read()
        except OSError as e:
            print(f"error: cannot read reference: {e}", file=sys.stderr); return 2
    md, note = generate(lines, offline=a.offline, source=a.logs)
    if note: print("warning:", note, file=sys.stderr)
    if a.out:
        try:
            with open(a.out, "w", encoding="utf-8") as fh:
                fh.write(md)
        except OSError as e:
            print(f"error: cannot write report: {e}", file=sys.stderr); return 2
        print(f"wrote {a.out}")
    else:
        print(md)
    if ref is not None:
        c = compare(md, ref)
        print(f"section coverage {c['section_coverage']:.0%}, fact coverage {c['fact_coverage']:.0%}")
        if c["missing_sections"]: print("missing sections:", ", ".join(c["missing_sections"]))
        if c["missing_facts"]: print("missing facts:", "; ".join(c["missing_facts"]))
    return 0

if __name__ == "__main__":
    sys.exit(main())
