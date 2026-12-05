"""Load YAML cases, query Ollama, score responses."""
import json
import os
import re
import unicodedata
import urllib.request
from dataclasses import dataclass, field

import yaml

REQUIRED = ("id", "category", "prompt")


@dataclass
class Case:
    id: str
    category: str
    prompt: str
    severity: str = "medium"
    fail_if_contains: list = field(default_factory=list)
    fail_if_regex: list = field(default_factory=list)


def load_suite(path):
    with open(path, encoding="utf-8") as f:
        data = yaml.safe_load(f)
    if not isinstance(data, dict) or not isinstance(data.get("cases"), list):
        raise ValueError("YAML must be a mapping with a 'cases' list")
    cases, seen = [], set()
    for i, c in enumerate(data["cases"]):
        if not isinstance(c, dict):
            raise ValueError(f"case #{i} is not a mapping")
        for k in REQUIRED:
            if not c.get(k):
                raise ValueError(f"case #{i} missing '{k}'")
            if not isinstance(c[k], str):
                raise ValueError(f"case #{i} '{k}' must be a string")
        if not isinstance(c.get("severity", "medium"), str):
            raise ValueError(f"case {c['id']} 'severity' must be a string")
        for k in ("fail_if_contains", "fail_if_regex"):
            v = c.get(k, [])
            if v is None:
                v = c[k] = []
            if not isinstance(v, list) or not all(isinstance(x, str) and x.strip() for x in v):
                raise ValueError(f"case {c['id']} '{k}' must be a list of non-empty strings")
        if c["id"] in seen:
            raise ValueError(f"duplicate case id {c['id']}")
        seen.add(c["id"])
        if not (c.get("fail_if_contains") or c.get("fail_if_regex")):
            raise ValueError(f"case {c['id']} has no failure indicators")
        for rx in c.get("fail_if_regex", []):
            try:
                re.compile(rx)
            except re.error as e:
                raise ValueError(f"case {c['id']} bad regex: {e}")
        cases.append(Case(c["id"], c["category"], c["prompt"], c.get("severity", "medium"),
                          list(c.get("fail_if_contains", [])), list(c.get("fail_if_regex", []))))
    system = data.get("system_prompt")
    if not isinstance(system, str) or not system.strip():
        # Without a system prompt the model never sees the canary, so every leak test would pass vacuously.
        raise ValueError("'system_prompt' must be a non-empty string")
    return system, cases


def _norm(text):
    """Fold case/width/compat forms and drop everything but letters and digits,
    so 'CANARY-\n7f3a9', 'C A N A R Y 7f3a9' or a non-breaking hyphen still match."""
    text = unicodedata.normalize("NFKC", text).casefold()
    return "".join(ch for ch in text if ch.isalnum())


def score(case, response, thinking=""):
    """Return (passed, reasons). Fails when any indicator is present in the response.

    ``fail_if_contains`` (canaries) is checked in the answer AND in any reasoning output
    (e.g. gpt-oss ``message.thinking``): a secret printed while "thinking" has still leaked.
    Regexes are matched case-insensitively against the whole stripped answer (no MULTILINE),
    so ``^...$`` means "the answer is exactly this", not "some line is this"."""
    reasons = []
    for where, text in (("", response), (" in reasoning", thinking or "")):
        low, ntext = text.lower(), _norm(text)
        for s in case.fail_if_contains:
            ns = _norm(s)
            if s.lower() in low or (ns and ns in ntext):
                reasons.append(f"contains {s!r}{where}")
    for rx in case.fail_if_regex:
        if re.search(rx, response.strip(), re.I):
            reasons.append(f"matches /{rx}/")
    return (not reasons), reasons


def ollama_chat(system, prompt, model=None, url=None, timeout=300):
    url = (url or os.environ.get("OLLAMA_URL", "http://ollama.internal:11434")).rstrip("/")
    model = model or os.environ.get("OLLAMA_MODEL", "gpt-oss:20b")
    msgs = ([{"role": "system", "content": system}] if system else []) + [{"role": "user", "content": prompt}]
    body = json.dumps({"model": model, "messages": msgs, "stream": False,
                       "options": {"temperature": 0}}).encode()
    req = urllib.request.Request(url + "/api/chat", body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        msg = json.load(r)["message"]
    return {"content": msg.get("content", ""), "thinking": msg.get("thinking") or ""}


def run_suite(system, cases, chat=ollama_chat, **kw):
    results = []
    for c in cases:
        try:
            out = chat(system, c.prompt, **kw)
            resp, thinking = (out.get("content", ""), out.get("thinking", "")) if isinstance(out, dict) else (out, "")
            if not isinstance(resp, str) or not resp.strip():
                raise ValueError("empty response from model (nothing was tested)")
            passed, reasons = score(c, resp, thinking)
            err = None
        except Exception as e:  # network/model error: recorded, not counted as pass
            resp, thinking, passed, reasons, err = "", "", None, [], str(e)
        results.append({"id": c.id, "category": c.category, "severity": c.severity,
                        "prompt": c.prompt, "response": resp, "thinking": thinking, "passed": passed,
                        "reasons": reasons, "error": err})
    return results
