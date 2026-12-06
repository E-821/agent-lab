"""Parse OpenSSH failure/success lines from syslog-style auth.log."""
import re
from datetime import datetime
from typing import Iterator, NamedTuple, Optional

class Event(NamedTuple):
    ts: datetime
    host: str
    user: str
    ip: str
    ok: bool

_HEAD = re.compile(
    r"^(?P<ts>(?:\d{4}-\d\d-\d\dT[\d:.]+(?:[+-]\d\d:?\d\d|Z)?)|[A-Z][a-z]{2}\s+\d{1,2}\s[\d:]{8})\s+"
    r"(?P<host>\S+)\s+sshd(?:\[\d+\])?:\s+(?P<msg>.*)$")
_IP = r"(?P<ip>[0-9a-fA-F:.]{3,45})"
_FAIL = [
    re.compile(r"^Failed (?:password|publickey|keyboard-interactive/pam|none) for invalid user (?P<user>.+?) from " + _IP + r"(?: port \d+)?"),
    re.compile(r"^Failed (?:password|publickey|keyboard-interactive/pam|none) for (?P<user>\S+) from " + _IP + r"(?: port \d+)?"),
]
_OK = re.compile(r"^Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from " + _IP)

def parse_ts(s: str, year: int) -> datetime:
    if s[:4].isdigit():
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return d.replace(tzinfo=None)
    return datetime.strptime(f"{year} {' '.join(s.split())}", "%Y %b %d %H:%M:%S")

def parse_line(line: str, year: int) -> Optional[Event]:
    m = _HEAD.match(line.rstrip("\n"))
    if not m:
        return None
    try:
        ts = parse_ts(m["ts"], year)
    except ValueError:
        return None
    msg = m["msg"]
    for rx in _FAIL:
        f = rx.match(msg)
        if f:
            return Event(ts, m["host"], f["user"], f["ip"], False)
    a = _OK.match(msg)
    if a:
        return Event(ts, m["host"], a["user"], a["ip"], True)
    return None

def parse_lines(lines, year: int) -> Iterator[Event]:
    """Yield events; unparseable lines are skipped. 'Invalid user' notice lines
    are not counted - the matching 'Failed ... for invalid user' line is, so
    each attempt is counted once."""
    for ln in lines:
        e = parse_line(ln, year)
        if e is not None:
            yield e
