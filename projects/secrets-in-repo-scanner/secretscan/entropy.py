import math
import re
from collections import Counter

B64 = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-")
HEX = set("0123456789abcdefABCDEF")
TOKEN = re.compile(r"[A-Za-z0-9+/=_\-]{20,}")


def shannon(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def high_entropy_tokens(line: str, b64_limit=4.5, hex_limit=3.0):
    """Yield (token, entropy) for long tokens whose entropy exceeds the charset-specific limit."""
    for m in TOKEN.finditer(line):
        tok = m.group(0)
        if "/" in tok and tok.count("/") > 2:  # looks like a path
            continue
        h = shannon(tok)
        limit = hex_limit if set(tok) <= HEX else b64_limit
        if set(tok) <= HEX and len(tok) < 32:
            continue
        if h >= limit and any(c.isdigit() for c in tok) and any(c.isalpha() for c in tok):
            yield tok, h
