import argparse
import json
import os
import sys
import tomllib

from .rules import load_gitleaks_toml
from .scanner import scan_repo, SEV_ORDER


def main(argv=None):
    ap = argparse.ArgumentParser(prog="secretscan", description="Scan a local repo for hard-coded secrets.")
    ap.add_argument("path", help="repository directory")
    ap.add_argument("--gitleaks-toml", help="gitleaks.toml to cross-check against")
    ap.add_argument("--no-entropy", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--min-severity", default="low", choices=list(SEV_ORDER))
    a = ap.parse_args(argv)
    if not os.path.isdir(a.path):
        print(f"error: {a.path!r} is not a directory", file=sys.stderr)
        return 2
    extra, bad_rules = [], []
    if a.gitleaks_toml:
        try:
            extra = load_gitleaks_toml(a.gitleaks_toml, skipped=bad_rules)
        except (OSError, tomllib.TOMLDecodeError) as e:
            print(f"error: cannot load {a.gitleaks_toml!r}: {e}", file=sys.stderr)
            return 2
        print(f"gitleaks: loaded {len(extra)} rule(s)", file=sys.stderr)
        if bad_rules:
            print(f"warning: {len(bad_rules)} gitleaks rule(s) not loaded (regex unsupported by Python): "
                  + ", ".join(bad_rules), file=sys.stderr)
    skipped = []
    fs = [f for f in scan_repo(a.path, extra, not a.no_entropy, skipped) if SEV_ORDER[f.severity] >= SEV_ORDER[a.min_severity]]
    if a.json:
        print(json.dumps([f.to_dict() for f in fs], indent=2))
    else:
        for f in fs:
            print(f"[{f.severity.upper():8}] {f.file}:{f.line}  {f.rule} ({f.source})  {f.redacted}")
        print(f"\n{len(fs)} suspected secret(s). Values are redacted; rotate anything real.")
    if skipped:
        print(f"note: skipped {len(skipped)} path(s) NOT scanned: "
              + "; ".join(f"{p} ({why})" for p, why in skipped[:10]) + (" ..." if len(skipped) > 10 else ""),
              file=sys.stderr)
    return 1 if fs else 0


if __name__ == "__main__":
    sys.exit(main())
