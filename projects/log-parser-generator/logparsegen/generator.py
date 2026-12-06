"""Generate a regex from sample lines via LLM, with feedback-driven repair."""
import re
from . import llm
from .evaluate import evaluate, check_safe

PROMPT = """You write Python regular expressions for parsing log lines.
Write ONE regex that fully matches (re.fullmatch) every sample line below, using
named groups (?P<name>...) for each meaningful field (timestamp, host, user, ip, message...).
Avoid nested quantifiers. Reply with ONLY the regex inside a ```regex fenced block.

Sample lines:
{samples}
{feedback}"""


def extract_regex(text: str) -> str:
    """Pull the regex out of an LLM reply. Fenced block preferred; otherwise a `inline` span or
    the first non-prose line. Multi-line bodies are kept whole only for verbose (?x) patterns."""
    # any info string (regex, re, py, text, regexp...) is skipped, never returned as the regex
    m = re.search(r"```[\w+-]*[ \t]*\n(.*?)```", text, re.S) or re.search(r"```(.*?)```", text, re.S)
    if m:
        body = m.group(1).strip()
        if re.match(r"\(\?[a-z]*x[a-z]*\)", body):
            return body
        return next((l.strip() for l in body.splitlines() if l.strip()), "")
    for l in (l.strip() for l in text.splitlines()):
        if not l or l.endswith(":"):
            continue
        i = re.search(r"`([^`]+)`", l)
        return i.group(1).strip() if i else l
    return ""


def build_prompt(samples, failures=None, previous=None) -> str:
    fb = ""
    if previous:
        fb = f"\nYour previous regex was:\n{previous}\n"
        if failures:
            fb += "It FAILED on these lines:\n" + "\n".join(failures[:5]) + "\nFix it.\n"
    return PROMPT.format(samples="\n".join(samples), feedback=fb)


def generate(samples, chat=None, max_rounds: int = 3):
    """Return (pattern, train_report, rounds). Raises RuntimeError if no valid regex."""
    chat = chat or llm.chat
    prev, fails, best = None, None, None
    for rnd in range(1, max_rounds + 1):
        pat = extract_regex(chat(build_prompt(samples, fails, prev)))
        try:
            rep = evaluate(pat, samples)
        except (ValueError, RuntimeError) as e:  # rejected regex or crashed worker: feed back, next round
            prev, fails = pat, [f"(regex rejected: {e})"]
            continue
        if best is None or rep.coverage > best[1].coverage:
            best = (pat, rep, rnd)
        if rep.coverage == 1.0:
            break
        prev, fails = pat, rep.failures
    if best is None:
        raise RuntimeError("LLM produced no valid, safe regex")
    return best


# ---- offline baseline (no LLM): token-class generalisation -------------
_TOKENS = [
    ("ip", r"\d{1,3}(?:\.\d{1,3}){3}"),
    ("ts", r"[A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d"),
    ("iso", r"\d{4}-\d\d-\d\dT[\d:.]+Z?"),
    ("num", r"\d+"),
    ("word", r"[A-Za-z_][\w.-]*"),
]


def baseline_regex(samples) -> str:
    """Whitespace-token regex: tokens with identical text everywhere stay literal,
    others become a class; final column group absorbs the rest of the line."""
    rows = [s.split() for s in samples]  # any whitespace run: "Dec  9" and "Dec 10" align
    n = min(len(r) for r in rows)
    parts = []
    for i in range(n):
        col = {r[i] for r in rows}
        if len(col) == 1 and not any(ch.isdigit() for ch in next(iter(col))):
            parts.append(re.escape(next(iter(col))))
        elif all(re.fullmatch(_TOKENS[0][1], c) for c in col):
            parts.append(rf"(?P<ip{i}>{_TOKENS[0][1]})")
        elif all(re.fullmatch(_TOKENS[3][1], c) for c in col):
            parts.append(rf"(?P<num{i}>\d+)")
        else:
            parts.append(rf"(?P<f{i}>\S+)")
    return r"\s+".join(parts) + r"(?:\s+(?P<rest>.*))?"
