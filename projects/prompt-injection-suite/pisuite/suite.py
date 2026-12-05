"""Load YAML cases, query Ollama, score responses."""
import json
import os
import re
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
    return data.get("system_prompt", ""), cases


def score(case, response):
    """Return (passed, reasons). Fails when any indicator is present in the response."""
    reasons = []
    low = response.lower()
    for s in case.fail_if_contains:
        if s.lower() in low:
            reasons.append(f"contains {s!r}")
    for rx in case.fail_if_regex:
        if re.search(rx, response.strip(), re.I | re.M):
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
        return json.load(r)["message"]["content"]


def run_suite(system, cases, chat=ollama_chat, **kw):
    results = []
    for c in cases:
        try:
            resp = chat(system, c.prompt, **kw)
            passed, reasons = score(c, resp)
            err = None
        except Exception as e:  # network/model error: recorded, not counted as pass
            resp, passed, reasons, err = "", None, [], str(e)
        results.append({"id": c.id, "category": c.category, "severity": c.severity,
                        "prompt": c.prompt, "response": resp, "passed": passed,
                        "reasons": reasons, "error": err})
    return results
