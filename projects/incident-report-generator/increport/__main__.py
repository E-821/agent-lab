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
    md, note = generate(lines, offline=a.offline, source=a.logs)
    if note: print("warning:", note, file=sys.stderr)
    if a.out:
        open(a.out, "w", encoding="utf-8").write(md); print(f"wrote {a.out}")
    else:
        print(md)
    if a.reference:
        c = compare(md, open(a.reference, encoding="utf-8").read())
        print(f"section coverage {c['section_coverage']:.0%}, fact coverage {c['fact_coverage']:.0%}")
        if c["missing_sections"]: print("missing sections:", ", ".join(c["missing_sections"]))
        if c["missing_facts"]: print("missing facts:", "; ".join(c["missing_facts"]))
    return 0

if __name__ == "__main__":
    sys.exit(main())
