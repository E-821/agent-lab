import argparse
import json
import sys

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
    extra = load_gitleaks_toml(a.gitleaks_toml) if a.gitleaks_toml else []
    fs = [f for f in scan_repo(a.path, extra, not a.no_entropy) if SEV_ORDER[f.severity] >= SEV_ORDER[a.min_severity]]
    if a.json:
        print(json.dumps([f.to_dict() for f in fs], indent=2))
    else:
        for f in fs:
            print(f"[{f.severity.upper():8}] {f.file}:{f.line}  {f.rule} ({f.source})  {f.redacted}")
        print(f"\n{len(fs)} suspected secret(s). Values are redacted; rotate anything real.")
    return 1 if fs else 0


if __name__ == "__main__":
    sys.exit(main())
