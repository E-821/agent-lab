"""Evaluate rules against JSON events."""
import json
import re
from functools import lru_cache
from pathlib import Path

from .rule import load_rule_file, RuleError


_MISSING = object()


def _resolve(cur, parts):
    """Walk `parts` through nested dicts. At each level try the longest-first
    join of remaining parts as a literal key, so flat keys such as "a.b"
    (ECS/flattened logs) and mixed layouts both resolve."""
    if not parts:
        return cur
    if not isinstance(cur, dict):
        return _MISSING
    lower = {}
    for k in cur:
        lower.setdefault(str(k).lower(), k)
    for i in range(len(parts), 0, -1):
        key = ".".join(parts[:i])
        real = key if key in cur else lower.get(key.lower(), _MISSING)
        if real is _MISSING:
            continue
        found = _resolve(cur[real], parts[i:])
        if found is not _MISSING:
            return found
    return _MISSING


def _get(event, fld):
    """Look up a field: dotted paths, flat dotted keys, case-insensitive keys."""
    found = _resolve(event, fld.split("."))
    return None if found is _MISSING else found


@lru_cache(maxsize=512)
def _glob(pattern):
    """Translate a Sigma wildcard (* and ?) to a regex; everything else is literal."""
    out = []
    for ch in pattern:
        out.append(".*" if ch == "*" else "." if ch == "?" else re.escape(ch))
    return re.compile("".join(out), re.DOTALL)


@lru_cache(maxsize=512)
def _regex(pattern):
    """Compile a rule regex. An unescaped `$` outside a character class becomes
    `\\Z`: Python's `$` also matches before a trailing newline, which lets
    `^abc$` match "abc\\n"."""
    out, i, in_class = [], 0, False
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern):
            out.append(pattern[i:i + 2])
            i += 2
            continue
        if in_class:
            in_class = ch != "]"
        elif ch == "[":
            in_class = True
            out.append(ch)
            if pattern[i + 1:i + 2] == "^":
                out.append("^")
                i += 1
            if pattern[i + 1:i + 2] == "]":  # leading ] is literal
                out.append("\\]")
                i += 1
            i += 1
            continue
        elif ch == "$":
            out.append(r"\Z")
            i += 1
            continue
        out.append(ch)
        i += 1
    return re.compile("".join(out))


def _one(op, actual, expected):
    a, e = str(actual).lower(), str(expected).lower()
    if op == "equals":
        if "*" in e or "?" in e:
            return _glob(e).fullmatch(a) is not None
        return a == e
    if op == "contains":
        return e in a
    if op == "startswith":
        return a.startswith(e)
    if op == "endswith":
        return a.endswith(e)
    if op == "re":
        return _regex(str(expected)).search(str(actual)) is not None
    return False


def _strings(node):
    """Yield every scalar value in an event (not keys), as text."""
    if isinstance(node, dict):
        for v in node.values():
            yield from _strings(v)
    elif isinstance(node, (list, tuple)):
        for v in node:
            yield from _strings(v)
    elif node is not None:
        yield str(node).lower()


def _matcher(m, event):
    if m.field == "*":
        texts = list(_strings(event))
        return any(str(v).lower() in t for v in m.values for t in texts)
    actual = _get(event, m.field)
    if actual is None:
        return any(v is None for v in m.values)  # `field: null` matches absence
    # A list-valued field matches if any element matches (Sigma semantics).
    items = actual if isinstance(actual, list) else [actual]
    hits = [v is not None and any(_one(m.op, it, v) for it in items) for v in m.values]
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


def load_logs(path, errors=None):
    """Load .json (array or object) and .jsonl files; tags each event with its source file.

    Unreadable files, invalid JSON and bad .jsonl lines are skipped and appended to
    `errors` (a list of (location, message)) so one bad file cannot hide every other result.
    """
    errors = errors if errors is not None else []
    events = []
    p = Path(path)
    if p.is_dir():
        files = sorted(f for f in p.iterdir() if f.is_file() and f.suffix in (".json", ".jsonl"))
    elif p.exists():
        files = [p]
    else:
        errors.append((str(p), "log path not found"))
        return events
    for f in files:
        try:
            text = f.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as e:
            errors.append((f.name, f"cannot read: {e}"))
            continue
        items = []
        if f.suffix == ".jsonl":
            for n, line in enumerate(text.splitlines(), 1):
                if not line.strip():
                    continue
                try:
                    items.append(json.loads(line))
                except json.JSONDecodeError as e:
                    errors.append((f"{f.name}:{n}", f"invalid JSON: {e}"))
        else:
            try:
                d = json.loads(text)
            except json.JSONDecodeError as e:
                errors.append((f.name, f"invalid JSON: {e}"))
                continue
            items = d if isinstance(d, list) else [d]
        for i, ev in enumerate(items):
            if not isinstance(ev, dict):
                errors.append((f"{f.name}:{i}", "event is not a JSON object"))
                continue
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
