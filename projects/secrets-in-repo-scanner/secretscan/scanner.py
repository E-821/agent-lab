import os
from dataclasses import dataclass, asdict

from .entropy import high_entropy_tokens
from .rules import BUILTIN, is_placeholder

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", "dist", "build"}
SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".gz", ".so", ".pyc", ".woff", ".ico", ".lock"}
MAX_BYTES = 1_000_000
IGNORE_MARK = "secretscan:ignore"
SEV_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


@dataclass
class Finding:
    file: str
    line: int
    rule: str
    description: str
    severity: str
    redacted: str
    source: str  # builtin | gitleaks | entropy

    def to_dict(self):
        return asdict(self)


def redact(s: str) -> str:
    s = s.strip()
    return s[:4] + "…" + f"[{len(s)} chars]" if len(s) > 8 else "***"


def iter_files(root):
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for fn in fns:
            p = os.path.join(dp, fn)
            if os.path.splitext(fn)[1].lower() in SKIP_EXT or os.path.islink(p):
                continue
            try:
                if os.path.getsize(p) > MAX_BYTES:
                    continue
            except OSError:
                continue
            yield p


def scan_text(text, relpath, rules=BUILTIN, extra_rules=(), entropy=True):
    findings, seen = [], set()
    for no, line in enumerate(text.splitlines(), 1):
        if IGNORE_MARK in line or len(line) > 2000:
            continue
        low = line.lower()
        hit_spans = []
        for src, rs in (("builtin", rules), ("gitleaks", extra_rules)):
            for r in rs:
                if r.keywords and not any(k in low for k in r.keywords):
                    continue
                for m in r.regex.finditer(line):
                    secret = m.group(1) if m.groups() and m.group(1) else m.group(0)
                    if is_placeholder(secret):
                        continue
                    key = (no, m.span())
                    # builtin wins; skip duplicate gitleaks hit on the same span
                    if src == "gitleaks" and any(a < m.end() and m.start() < b for a, b in hit_spans):
                        continue
                    hit_spans.append(m.span())
                    findings.append(Finding(relpath, no, r.id, r.description, r.severity, redact(secret), src))
        if entropy:
            for tok, h in high_entropy_tokens(line):
                i = line.find(tok)
                if any(a <= i < b for a, b in hit_spans) or is_placeholder(tok):
                    continue
                findings.append(Finding(relpath, no, "high-entropy", f"High-entropy string (H={h:.2f})",
                                        "medium", redact(tok), "entropy"))
    return findings


def scan_repo(root, extra_rules=(), entropy=True):
    out = []
    for p in iter_files(root):
        try:
            with open(p, "rb") as fh:
                raw = fh.read()
        except OSError:
            continue
        if b"\0" in raw[:1024]:
            continue
        out += scan_text(raw.decode("utf-8", "replace"), os.path.relpath(p, root), BUILTIN, extra_rules, entropy)
    out.sort(key=lambda f: (-SEV_ORDER[f.severity], f.file, f.line))
    return out
