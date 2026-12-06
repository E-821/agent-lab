"""Evaluate rules against JSON events."""
import fnmatch
import json
import re
from pathlib import Path

from .rule import load_rule_file, RuleError


def _get(event, fld):
    """Look up a field, supporting dotted paths and case-insensitive keys."""
    cur = event
    for part in fld.split("."):
        if not isinstance(cur, dict):
            return None
        if part in cur:
            cur = cur[part]
        else:
            lk = {k.lower(): k for k in cur}
            if part.lower() not in lk:
                return None
            cur = cur[lk[part.lower()]]
    return cur


def _one(op, actual, expected):
    a, e = str(actual).lower(), str(expected).lower()
    if op == "equals":
        if "*" in e or "?" in e:
            return fnmatch.fnmatchcase(a, e)
        return a == e
    if op == "contains":
        return e in a
    if op == "startswith":
        return a.startswith(e)
    if op == "endswith":
        return a.endswith(e)
    if op == "re":
        return re.search(str(expected), str(actual)) is not None
    return False


def _matcher(m, event):
    if m.field == "*":
        text = json.dumps(event).lower()
        return any(str(v).lower() in text for v in m.values)
    actual = _get(event, m.field)
    if actual is None:
        return any(v is None for v in m.values)  # `field: null` matches absence
    hits = [v is not None and _one(m.op, actual, v) for v in m.values]
    return all(hits) if m.require_all else any(hits)


def _sel(alts, event):
    return any(all(_matcher(m, event) for m in alt) for alt in alts)


def _eval(node, rule, event):
    k = node[0]
    if k == "sel":
        return _sel(rule.selections[node[1]], event)
    if k == "not":
        return not _eval(node[1], rule, event)
    if k == "and":
        return _eval(node[1], rule, event) and _eval(node[2], rule, event)
    if k == "or":
        return _eval(node[1], rule, event) or _eval(node[2], rule, event)
    results = [_sel(rule.selections[n], event) for n in node[1]]
    return any(results) if k == "any" else all(results)


def matches(rule, event):
    return _eval(rule.ast, rule, event)


def load_logs(path):
    """Load .json (array or object) and .jsonl files; tags each event with its source file."""
    events = []
    p = Path(path)
    files = sorted(p.glob("*.json*")) if p.is_dir() else [p]
    for f in files:
        text = f.read_text(encoding="utf-8")
        if f.suffix == ".jsonl":
            items = [json.loads(l) for l in text.splitlines() if l.strip()]
        else:
            d = json.loads(text)
            items = d if isinstance(d, list) else [d]
        for i, ev in enumerate(items):
            events.append((f"{f.name}:{i}", ev))
    return events


def load_rules(path):
    p = Path(path)
    files = sorted(list(p.glob("*.yml")) + list(p.glob("*.yaml"))) if p.is_dir() else [p]
    rules, errors = [], []
    for f in files:
        try:
            rules.append(load_rule_file(f))
        except (RuleError, Exception) as e:
            errors.append((str(f), str(e)))
    return rules, errors


def run(rules, events):
    out = []
    for r in rules:
        hits = [(ref, ev) for ref, ev in events if matches(r, ev)]
        out.append({"rule": r, "hits": hits})
    return out
