import re
from .rules import INJECTION_RE, PII_RE, DIGIT_RUN_RE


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


def find_cards(text):
    """Return (start, end) spans of Luhn-valid 13-16 digit card numbers.

    A greedy regex can swallow neighbouring digits ("ref 12 4111 1111 1111 1111"),
    fail Luhn, and then skip the real card. Instead, split each digit run into its
    separator-delimited groups and test every contiguous window of whole groups,
    longest first. An unbroken run (e.g. an order id) is only tested as a whole,
    so long ids aren't partially redacted by chance Luhn hits.
    """
    spans = []
    for run in DIGIT_RUN_RE.finditer(text):
        groups = [(m.start() + run.start(), m.end() + run.start())
                  for m in re.finditer(r"\d+", run.group(0))]
        i = 0
        while i < len(groups):
            best = None
            for j in range(len(groups) - 1, i - 1, -1):  # longest window first
                s, e = groups[i][0], groups[j][1]
                if luhn_ok(text[s:e]):
                    best = (j, (s, e))
                    break
            if best:
                spans.append(best[1]); i = best[0] + 1
            else:
                i += 1
    return spans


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
    cards = find_cards(text)
    for s, e in reversed(cards):
        text = text[:s] + "[REDACTED:CREDIT_CARD]" + text[e:]
    if cards:
        counts["CREDIT_CARD"] = len(cards)
    for name, rx in PII_RE.items():
        def sub(m, name=name):
            counts[name] = counts.get(name, 0) + 1
            return f"[REDACTED:{name}]"
        text = rx.sub(sub, text)
    return text, counts
