import os
import re
from dataclasses import dataclass, asdict

from .entropy import high_entropy_tokens
from .rules import BUILTIN, is_placeholder

# Only VCS metadata, vendored dependencies and caches are skipped. build/dist and *.lock are
# scanned: generated artifacts and lock files do leak registry tokens and embedded keys.
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox"}
SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".gz", ".so", ".pyc", ".woff", ".ico"}
MAX_BYTES = 50_000_000
# Long lines are scanned in overlapping windows (bounds regex cost on minified files without skipping).
WINDOW, OVERLAP = 2000, 300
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


def iter_files(root, skipped=None):
    """Yield files to scan. Anything not scanned is appended to ``skipped`` as (relpath, reason)."""
    def skip(p, why):
        if skipped is not None:
            skipped.append((os.path.relpath(p, root), why))

    for dp, dns, fns in os.walk(root, onerror=lambda e: skip(e.filename or root, f"unreadable: {e.strerror}")):
        for d in dns:
            if d in SKIP_DIRS:
                skip(os.path.join(dp, d), "excluded directory")
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for fn in fns:
            p = os.path.join(dp, fn)
            if os.path.splitext(fn)[1].lower() in SKIP_EXT:
                skip(p, "binary extension")
            elif os.path.islink(p):
                skip(p, "symlink")
            else:
                try:
                    if os.path.getsize(p) > MAX_BYTES:
                        skip(p, f"larger than {MAX_BYTES // 1_000_000} MB")
                        continue
                except OSError as e:
                    skip(p, f"unreadable: {e.strerror}")
                    continue
                yield p


def decode(raw: bytes):
    """Return (text, is_binary). Handles UTF-16/32 (BOM or NUL-interleaved); other NUL data is 'strings'-extracted."""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", "replace"), False
    if b"\0" not in raw:
        return raw.decode("utf-8", "replace"), False
    head = raw[:4096]
    if len(head) >= 4:
        even, odd = head[0::2].count(0) / len(head[0::2]), head[1::2].count(0) / len(head[1::2])
        if odd > 0.3 > even:
            return raw.decode("utf-16-le", "replace"), False
        if even > 0.3 > odd:
            return raw.decode("utf-16-be", "replace"), False
    # Real binary (or a NUL-padded text file): scan every printable run instead of skipping the file.
    return re.sub(rb"[^\x20-\x7e\t\r\n]+", b"\n", raw).decode("ascii"), True


def _windows(line):
    if len(line) <= WINDOW:
        yield 0, line
        return
    step = WINDOW - OVERLAP
    for off in range(0, len(line), step):
        yield off, line[off:off + WINDOW]
        if off + WINDOW >= len(line):
            break


def scan_text(text, relpath, rules=BUILTIN, extra_rules=(), entropy=True):
    findings = []
    for no, line in enumerate(text.splitlines(), 1):
        if IGNORE_MARK in line:
            continue
        hit_spans, seen = [], set()
        for off, seg in _windows(line):
            low = seg.lower()
            for src, rs in (("builtin", rules), ("gitleaks", extra_rules)):
                for r in rs:
                    if r.keywords and not any(k in low for k in r.keywords):
                        continue
                    for m in r.regex.finditer(seg):
                        span = (m.start() + off, m.end() + off)
                        if (r.id, span) in seen:
                            continue
                        secret = m.group(1) if m.groups() and m.group(1) else m.group(0)
                        if is_placeholder(secret):
                            continue
                        # builtin wins; skip duplicate gitleaks hit on the same span
                        if src == "gitleaks" and any(a < span[1] and span[0] < b for a, b in hit_spans):
                            continue
                        seen.add((r.id, span))
                        hit_spans.append(span)
                        findings.append(Finding(relpath, no, r.id, r.description, r.severity, redact(secret), src))
            if entropy:
                for tok, h in high_entropy_tokens(seg):
                    i = seg.find(tok) + off
                    if ("entropy", i) in seen or any(a <= i < b for a, b in hit_spans) or is_placeholder(tok):
                        continue
                    seen.add(("entropy", i))
                    findings.append(Finding(relpath, no, "high-entropy", f"High-entropy string (H={h:.2f})",
                                            "medium", redact(tok), "entropy"))
    return findings


def scan_repo(root, extra_rules=(), entropy=True, skipped=None):
    out = []
    for p in iter_files(root, skipped):
        rel = os.path.relpath(p, root)
        try:
            with open(p, "rb") as fh:
                raw = fh.read()
        except OSError as e:
            if skipped is not None:
                skipped.append((rel, f"unreadable: {e.strerror}"))
            continue
        text, binary = decode(raw)
        # Entropy on extracted binary strings is pure noise; pattern rules still run.
        out += scan_text(text, rel, BUILTIN, extra_rules, entropy and not binary)
    out.sort(key=lambda f: (-SEV_ORDER[f.severity], f.file, f.line))
    return out
