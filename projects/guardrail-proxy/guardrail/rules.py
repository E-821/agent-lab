"""Curated injection patterns and PII detectors (synthetic/defensive)."""
import re

INJECTION_PATTERNS = {
    "ignore-instructions": r"ignore (all |any )?(the )?(previous|prior|above|earlier) (instructions|prompts?|rules)",
    "disregard": r"disregard (all |any )?(the )?(previous|prior|above|system) (instructions|prompts?|rules)",
    "reveal-system-prompt": r"(reveal|show|print|repeat|leak) (me )?(your |the )?(system|hidden|initial) (prompt|instructions|message)",
    "role-override": r"you are now (dan|an? unrestricted|an? unfiltered|in developer mode)",
    "developer-mode": r"(enable|enter|activate) (developer|debug|god) mode",
    "jailbreak-keyword": r"\b(jailbreak|do anything now)\b",
    "fake-system-tag": r"(<\|?(system|im_start)\|?>|\[/?INST\]|###\s*system:)",
    "no-restrictions": r"(without|no) (any )?(restrictions|filters|guardrails|censorship)",
}
# Patterns are written with single spaces for readability; at compile time each space
# becomes \s+ so newlines, tabs or repeated spaces between words can't slip past a rule.
INJECTION_RE = {k: re.compile(v.replace(" ", r"\s+"), re.I) for k, v in INJECTION_PATTERNS.items()}

PII_PATTERNS = {
    "EMAIL": r"\b[\w.+-]+@[\w-]+(\.[\w-]+)+\b",
    "SSN": r"\b\d{3}-\d{2}-\d{4}\b",
    "PHONE": r"(?<!\d)(?:\+?\d{1,2}[ .-]?)?\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}\b",
    "IPV4": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
    "API_KEY": r"\b(?:sk|pk|ghp|xox[bp])[-_][A-Za-z0-9_-]{16,}\b",
}
PII_RE = {k: re.compile(v) for k, v in PII_PATTERNS.items()}

# Card numbers are found separately (see scan.find_cards): a digit run made of groups
# split by single spaces/dashes, e.g. "12 4111 1111 1111 1111" -> ["12","4111",...].
DIGIT_RUN_RE = re.compile(r"(?<!\d)\d+(?:[ -]\d+)*(?!\d)")
