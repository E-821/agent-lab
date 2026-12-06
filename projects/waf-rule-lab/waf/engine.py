"""A small interpreter for a subset of ModSecurity's SecRule language.

Supported: SecRule/SecAction, variables ARGS, ARGS_NAMES, REQUEST_URI, REQUEST_COOKIES,
REQUEST_BODY, REQUEST_HEADERS[:Name], TX:name; operators @rx @contains @ge @gt;
transforms urlDecodeUni, htmlEntityDecode, lowercase, removeNulls, compressWhitespace,
replaceComments; actions id, msg, deny, pass, status, setvar (=n, =+n).
Not a replacement for ModSecurity - it exists so rules can be unit-tested offline.
"""
from __future__ import annotations
import html, json, re
from email.parser import BytesParser
from email.policy import HTTP
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, unquote_plus


@dataclass
class Request:
    method: str = "GET"
    uri: str = "/"
    headers: dict = field(default_factory=dict)
    body: str = ""

    @property
    def _ctype(self) -> str:
        return {k.lower(): v for k, v in self.headers.items()}.get("content-type", "").lower()

    @property
    def _body_args(self):
        """Body parsed into (name, value) pairs, or None if the body is opaque."""
        if not self.body:
            return []
        ct = self._ctype
        if "x-www-form-urlencoded" in ct:
            return parse_qsl(self.body, keep_blank_values=True)
        if "json" in ct:
            try:
                return _flatten_json(json.loads(self.body))
            except (ValueError, RecursionError):
                return None
        if ct.startswith("multipart/"):
            try:
                msg = BytesParser(policy=HTTP).parsebytes(
                    f"Content-Type: {self._ctype_raw}\r\n\r\n".encode() + self.body.encode("utf-8", "surrogateescape"))
                out = []
                for part in msg.iter_parts():
                    name = part.get_param("name", header="content-disposition") or ""
                    fn = part.get_filename()
                    payload = part.get_payload(decode=True) or b""
                    out.append((str(name), payload.decode("utf-8", "replace")))
                    if fn:
                        out.append(("filename", str(fn)))
                return out
            except Exception:
                return None
        return None

    @property
    def _ctype_raw(self) -> str:
        return {k.lower(): v for k, v in self.headers.items()}.get("content-type", "")

    @property
    def args(self) -> list[tuple[str, str]]:
        # Servers treat everything after the first '?' as the query, '#' included
        # (a fragment is never sent by a real client), so don't use urlsplit() here.
        out = parse_qsl(self.uri.partition("?")[2], keep_blank_values=True)
        return out + (self._body_args or [])

    @property
    def raw_body(self) -> str:
        """Body text for variables that need it: only when it was NOT parsed into ARGS."""
        return self.body if self._body_args is None else ""

    @property
    def cookies(self) -> list[tuple[str, str]]:
        raw = {k.lower(): v for k, v in self.headers.items()}.get("cookie", "")
        return [tuple(p.strip().split("=", 1)) if "=" in p else (p.strip(), "")
                for p in raw.split(";") if p.strip()]


def _flatten_json(o, key=""):
    if isinstance(o, dict):
        out = []
        for k, v in o.items():
            out.append(("json.key", str(k)))
            out += _flatten_json(v, str(k))
        return out
    if isinstance(o, list):
        return [p for v in o for p in _flatten_json(v, key)]
    return [(key, "" if o is None else str(o))]


def _url_decode(s):  # %uXXXX too, as in ModSecurity
    s = re.sub(r"%u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), s)
    return unquote_plus(s)

TRANSFORMS = {
    "urldecodeuni": _url_decode,
    "htmlentitydecode": html.unescape,
    "lowercase": str.lower,
    "removenulls": lambda s: s.replace("\x00", ""),
    "compresswhitespace": lambda s: re.sub(r"\s+", " ", s),
    "replacecomments": lambda s: re.sub(r"/\*.*?\*/", " ", s, flags=re.S),
}


@dataclass
class Rule:
    id: int
    variables: list[str]
    operator: str
    argument: str
    transforms: list[str]
    actions: dict
    setvars: list[str]
    line: int = 0


def _split_actions(s: str):
    parts, cur, q = [], "", False
    for ch in s:
        if ch == "'":
            q = not q
        if ch == "," and not q:
            parts.append(cur); cur = ""
        else:
            cur += ch
    parts.append(cur)
    return [p.strip() for p in parts if p.strip()]


SUPPORTED_ACTIONS = {"id", "phase", "msg", "deny", "pass", "status", "nolog", "log", "auditlog",
                     "noauditlog", "tag", "severity", "setenv"}


def _parse_actions(s: str):
    actions, transforms, setvars = {}, [], []
    for a in _split_actions(s):
        k, _, v = a.partition(":")
        v = v.strip("'")
        if k == "t":
            if v.lower() not in TRANSFORMS and v != "none":
                raise ValueError(f"unknown transform {v!r}")
            if v != "none":
                transforms.append(v.lower())
        elif k == "setvar":
            setvars.append(v)
        elif k in SUPPORTED_ACTIONS:
            actions[k] = v
        else:
            raise ValueError(f"unsupported action {k!r} (it would be silently ignored)")
    return actions, transforms, setvars


def parse_rules(text: str) -> list[Rule]:
    rules = []
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("SecRuleEngine"):
            continue
        toks = _tokens(line)
        if toks[0] == "SecAction":
            actions, tr, sv = _parse_actions(toks[1])
            rules.append(Rule(int(actions["id"]), [], "", "", tr, actions, sv, n))
        elif toks[0] == "SecRule":
            op = toks[2]
            m = re.match(r"@(\w+)\s*(.*)", op, re.S)
            if not m:
                raise ValueError(f"line {n}: bad operator {op!r}")
            if m.group(1) not in ("rx", "contains", "ge", "gt"):
                raise ValueError(f"line {n}: unsupported operator @{m.group(1)}")
            actions, tr, sv = _parse_actions(toks[3])
            rules.append(Rule(int(actions["id"]), toks[1].split("|"), m.group(1), m.group(2),
                              tr, actions, sv, n))
        else:
            raise ValueError(f"line {n}: unsupported directive {toks[0]}")
    return rules


def _tokens(line):
    """Split on whitespace, honouring double quotes (backslash-escaped quotes allowed)."""
    return [m.group(1) if m.group(1) is not None else m.group(2)
            for m in re.finditer(r'"((?:[^"\\]|\\.)*)"|(\S+)', line)]


@dataclass
class Decision:
    blocked: bool
    status: int
    score: int
    matched: list  # (rule id, msg)


class WAF:
    def __init__(self, rules: list[Rule]):
        self.rules = rules
        ids = [r.id for r in rules]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate rule ids")
        self._rx = {r.id: re.compile(r.argument) for r in rules if r.operator == "rx"}

    @classmethod
    def from_file(cls, path):
        with open(path, encoding="utf-8") as f:
            return cls(parse_rules(f.read()))

    def _values(self, var: str, req: Request, tx: dict):
        name, _, sel = var.partition(":")
        if name == "ARGS": return [v for _, v in req.args]
        if name == "ARGS_NAMES": return [k for k, _ in req.args]
        if name == "REQUEST_URI": return [req.uri]
        if name == "REQUEST_COOKIES": return [v for _, v in req.cookies]
        if name == "REQUEST_BODY": return [req.raw_body] if req.raw_body else []
        if name == "REQUEST_HEADERS":
            h = {k.lower(): v for k, v in req.headers.items()}
            return [h[sel.lower()]] if sel and sel.lower() in h else ([] if sel else list(h.values()))
        if name == "TX": return [str(tx.get(sel.lower(), 0))]
        raise ValueError(f"unsupported variable {var}")

    def inspect(self, req: Request) -> Decision:
        tx, matched, blocked, status = {}, [], False, 200
        for r in self.rules:
            hit = not r.variables  # SecAction always fires
            for var in r.variables:
                for val in self._values(var, req, tx):
                    for t in r.transforms:
                        val = TRANSFORMS[t](val)
                    if self._match(r, val, tx):
                        hit = True; break
                if hit: break
            if not hit:
                continue
            if r.variables:
                matched.append((r.id, r.actions.get("msg", "")))
            for sv in r.setvars:
                k, _, v = sv.partition("=")
                k = k.removeprefix("tx.").lower()
                tx[k] = tx.get(k, 0) + int(v[1:]) if v.startswith("+") else int(v)
            if r.actions.get("deny") is not None or "deny" in r.actions:
                blocked, status = True, int(r.actions.get("status", 403))
                break
        return Decision(blocked, status, int(tx.get("anomaly_score", 0)), matched)

    @staticmethod
    def _match(r, val, tx):
        if r.operator in ("ge", "gt") and any(
                m.lower() not in tx for m in re.findall(r"%\{tx\.(\w+)\}", r.argument)):
            return False  # unset macro: never match (an unset threshold must not mean 0)
        arg = re.sub(r"%\{tx\.(\w+)\}", lambda m: str(tx.get(m.group(1).lower(), 0)), r.argument)
        if r.operator == "rx": return bool(r_rx(arg, val))
        if r.operator == "contains": return arg in val
        try:
            return int(val) >= int(arg) if r.operator == "ge" else int(val) > int(arg)
        except ValueError:
            return False


_cache: dict = {}
def r_rx(pattern, val):
    if pattern not in _cache:
        _cache[pattern] = re.compile(pattern)
    return _cache[pattern].search(val)
