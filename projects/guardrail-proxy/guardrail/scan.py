from .rules import INJECTION_RE, PII_RE


def luhn_ok(s):
    d = [int(c) for c in s if c.isdigit()]
    if not 13 <= len(d) <= 16:
        return False
    t = 0
    for i, x in enumerate(reversed(d)):
        if i % 2:
            x = x * 2 - 9 if x > 4 else x * 2
        t += x
    return t % 10 == 0


def sanitize_prompt(text):
    """Remove injection phrases. Returns (clean_text, [rule names hit])."""
    hits = []
    for name, rx in INJECTION_RE.items():
        if rx.search(text):
            hits.append(name)
            text = rx.sub("[removed]", text)
    return text, hits


def redact_pii(text):
    """Redact PII. Returns (redacted_text, {type: count})."""
    counts = {}
    for name, rx in PII_RE.items():
        def sub(m, name=name):
            if name == "CREDIT_CARD" and not luhn_ok(m.group(0)):
                return m.group(0)
            counts[name] = counts.get(name, 0) + 1
            return f"[REDACTED:{name}]"
        text = rx.sub(sub, text)
    return text, counts
