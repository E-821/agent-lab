"""Parse a (simplified) Sigma rule into a Rule object with a compiled condition."""
import re
from dataclasses import dataclass, field
import yaml

MODIFIERS = {"contains", "startswith", "endswith", "re", "all"}


class RuleError(ValueError):
    pass


@dataclass
class Matcher:
    field: str
    op: str          # equals|contains|startswith|endswith|re
    values: list
    require_all: bool = False


@dataclass
class Rule:
    id: str
    title: str
    level: str
    logsource: dict
    selections: dict  # name -> list of alternatives; each alternative = list[Matcher] (AND)
    condition: str
    tags: list = field(default_factory=list)
    path: str = ""
    ast: tuple = None


def _parse_selection(name, body):
    if isinstance(body, dict):
        alts = [body]
    elif isinstance(body, list) and all(isinstance(b, dict) for b in body):
        alts = body
    elif isinstance(body, list):  # keyword list: match anywhere in the event
        return [[Matcher("*", "contains", [str(v) for v in body])]]
    else:
        raise RuleError(f"selection {name!r} must be a map or list")
    if not alts:
        raise RuleError(f"selection {name!r} is empty")
    out = []
    for alt in alts:
        if not alt:
            raise RuleError(f"selection {name!r} contains an empty map (would match every event)")
        ms = []
        for key, val in alt.items():
            fld, *mods = str(key).split("|")
            bad = [m for m in mods if m not in MODIFIERS]
            if bad:
                raise RuleError(f"unsupported modifier {bad[0]!r} in {key!r}")
            op = next((m for m in mods if m != "all"), "equals")
            vals = val if isinstance(val, list) else [val]
            if op == "re":
                for v in vals:
                    try:
                        re.compile(str(v))
                    except re.error as e:
                        raise RuleError(f"bad regex {v!r}: {e}")
            ms.append(Matcher(fld, op, vals, "all" in mods))
        out.append(ms)
    return out


# ---- condition parser: or < and < not < atom ----
_TOK = re.compile(r"\(|\)|[^\s()]+")


def parse_condition(text, names):
    toks = _TOK.findall(text)
    pos = 0

    def peek():
        return toks[pos].lower() if pos < len(toks) else None

    def take():
        nonlocal pos
        pos += 1
        return toks[pos - 1]

    def expr():
        node = term()
        while peek() == "or":
            take()
            node = ("or", node, term())
        return node

    def term():
        node = factor()
        while peek() == "and":
            take()
            node = ("and", node, factor())
        return node

    def factor():
        if peek() == "not":
            take()
            return ("not", factor())
        if peek() == "(":
            take()
            n = expr()
            if peek() != ")":
                raise RuleError("missing ')' in condition")
            take()
            return n
        if peek() in ("1", "all") and pos + 2 < len(toks) + 0 and toks[pos + 1].lower() == "of":
            quant = take().lower()
            take()
            pat = take()
            if pat.lower() == "them":
                sel = list(names)
            else:
                sel = [n for n in names if re.fullmatch(re.escape(pat).replace(r"\*", ".*"), n)]
            if not sel:
                raise RuleError(f"no selections match {pat!r}")
            return ("any" if quant == "1" else "allof", sel)
        if peek() is None:
            raise RuleError("unexpected end of condition")
        n = take()
        if n not in names:
            raise RuleError(f"unknown selection {n!r} in condition")
        return ("sel", n)

    tree = expr()
    if pos != len(toks):
        raise RuleError(f"unexpected token {toks[pos]!r} in condition")
    return tree


def parse_rule(data, path=""):
    if not isinstance(data, dict):
        raise RuleError("rule must be a YAML map")
    det = data.get("detection")
    if not isinstance(det, dict) or "condition" not in det:
        raise RuleError("missing detection.condition")
    cond = det["condition"]
    if isinstance(cond, list):
        cond = " or ".join(f"({c})" for c in cond)
    sels = {k: _parse_selection(k, v) for k, v in det.items() if k != "condition"}
    r = Rule(
        id=str(data.get("id", data.get("title", path))),
        title=str(data.get("title", "untitled")),
        level=str(data.get("level", "medium")),
        logsource=data.get("logsource") or {},
        selections=sels,
        condition=str(cond),
        tags=data.get("tags") or [],
        path=path,
    )
    r.ast = parse_condition(r.condition, list(sels))
    return r


def load_rule_file(path):
    with open(path, encoding="utf-8") as f:
        return parse_rule(yaml.safe_load(f), str(path))
