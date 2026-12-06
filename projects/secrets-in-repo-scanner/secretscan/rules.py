"""Secret-detection rules (Gitleaks-compatible subset) + loader for gitleaks.toml."""
import re
import tomllib
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    description: str
    regex: re.Pattern
    severity: str = "high"
    keywords: tuple = ()


def _r(id_, desc, pat, sev="high", kw=()):
    return Rule(id_, desc, re.compile(pat), sev, tuple(kw))


# Built-in rules modelled on the public Gitleaks default ruleset.
BUILTIN = [
    _r("aws-access-key-id", "AWS access key ID", r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[A-Z0-9]{16}\b", "critical", ["akia", "asia", "agpa", "aida", "aroa"]),
    _r("aws-secret-key", "AWS secret access key assignment",
       r"(?i)aws.{0,20}?(?:secret|sk).{0,10}?[=:]\s*['\"]?([A-Za-z0-9/+=]{40})\b", "critical", ["aws"]),
    _r("github-pat", "GitHub personal access token", r"\bgh[pousr]_[A-Za-z0-9]{36}\b", "critical", ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"]),
    _r("github-fine-grained-pat", "GitHub fine-grained personal access token", r"\bgithub_pat_[A-Za-z0-9_]{22,255}\b", "critical", ["github_pat_"]),
    _r("slack-token", "Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{10,48}\b", "high", ["xox"]),
    _r("google-api-key", "Google API key", r"\bAIza[0-9A-Za-z_\-]{35}\b", "high", ["aiza"]),
    _r("stripe-key", "Stripe live key", r"\b[sr]k_live_[0-9a-zA-Z]{24,}\b", "critical", ["_live_"]),
    _r("private-key", "Private key block", r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----", "critical", ["private key"]),
    _r("certificate", "Certificate block (check it is public-only)", r"-----BEGIN CERTIFICATE-----", "low", ["certificate"]),
    _r("jwt", "JSON Web Token", r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b", "medium", ["eyj"]),
    _r("url-credentials", "Credentials embedded in URL", r"\b[a-z][a-z0-9+.-]*://[^\s:/@'\"]+:([^\s:/@'\"]{4,})@[^\s/'\"]+", "high", ["://"]),
    _r("generic-password", "Hard-coded password/secret/token assignment",
       r"(?i)(?:password|passwd|pwd|secret|api[_-]?key|token|auth)\w*['\"]?\s*[=:]\s*['\"]([^'\"\s]{6,})['\"]", "medium",
       ["pass", "pwd", "secret", "key", "token", "auth"]),
]

_PLACEHOLDER = re.compile(r"(?i)^(?:x+|\*+|changeme|change_me|example|placeholder|your[_-](?:[a-z]+[_-])*(?:api[_-]?key|key|token|password|passwd|pass|secret|id|value|here)(?:[_-]here)?|<[a-z_ -]+>|\$\{.*\}|\{\{.*\}\}|none|null|true|false|test|password|secret)$")


def is_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER.match(value)) or len(set(value)) <= 2


def load_gitleaks_toml(path, skipped=None):
    """Load [[rules]] from a gitleaks.toml (used to cross-check with the upstream list).

    Rules whose regex Python cannot compile are not loaded; their ids are appended to
    ``skipped`` (if given) so callers can warn. Gitleaks allowlists/entropy fields are ignored.
    """
    with open(path, "rb") as fh:
        data = tomllib.load(fh)
    rules = []
    for r in data.get("rules", []):
        pat = r.get("regex")
        if not pat:
            continue
        # Go RE2 inline flags like (?i) are fine in Python; skip anything Python can't compile.
        try:
            rx = re.compile(pat)
        except re.error:
            if skipped is not None:
                skipped.append(r.get("id", "unknown"))
            continue
        rules.append(Rule("gitleaks:" + r.get("id", "unknown"), r.get("description", ""), rx, "high",
                          tuple(k.lower() for k in r.get("keywords", []))))
    return rules
