"""Parse OpenSSH failure/success lines from syslog-style auth.log."""
import calendar
import ipaddress
import re
from datetime import datetime, timezone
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
_IP = r"(?P<ip>\S+)"
# The tail is anchored to end-of-line and the username is greedy, so the LAST
# " from <ip> port N" wins: an attacker-chosen username containing
# " from 10.0.0.5 port 1" cannot spoof the source address.
_TAIL = r"(?: port \d+(?: ssh2(?::\s.*)?)?)?\s*$"
_METHODS = r"(?:password|publickey|keyboard-interactive/pam|none)"
_FAIL = [
    re.compile(r"^Failed " + _METHODS + r" for invalid user (?P<user>.+) from " + _IP + _TAIL),
    re.compile(r"^Failed " + _METHODS + r" for (?P<user>.+) from " + _IP + _TAIL),
]
_OK = re.compile(r"^Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>.+) from " + _IP + _TAIL)
_HOSTNAME = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9_]([A-Za-z0-9_-]{0,62})(\.[A-Za-z0-9_][A-Za-z0-9_-]{0,62})*\.?$")

def norm_source(tok: str) -> Optional[str]:
    """Canonical source: a valid IPv4/IPv6 address (zone id kept), or a
    hostname (sshd logs these with UseDNS). Garbage such as '1.2.3.4.5.6'
    (numeric-looking but not an address) is rejected."""
    try:
        return str(ipaddress.ip_address(tok))
    except ValueError:
        pass
    if re.fullmatch(r"[0-9.]+", tok) or not _HOSTNAME.match(tok):
        return None
    return tok.lower().rstrip(".")

def parse_ts(s: str, year: int) -> datetime:
    if s[:4].isdigit():
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if d.tzinfo is not None:  # convert to UTC instead of discarding the offset
            d = d.astimezone(timezone.utc).replace(tzinfo=None)
        return d
    parts = " ".join(s.split())
    if parts.startswith("Feb 29 ") and not calendar.isleap(year):
        # syslog has no year; Feb 29 proves it was a leap year. Use the most
        # recent leap year <= year rather than silently dropping the line.
        year -= 1
        while not calendar.isleap(year):
            year -= 1
    return datetime.strptime(f"{year} {parts}", "%Y %b %d %H:%M:%S")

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
            ip = norm_source(f["ip"])
            return Event(ts, m["host"], f["user"], ip, False) if ip else None
    a = _OK.match(msg)
    if a:
        ip = norm_source(a["ip"])
        return Event(ts, m["host"], a["user"], ip, True) if ip else None
    return None

def parse_lines(lines, year: int) -> Iterator[Event]:
    """Yield events; unparseable lines are skipped. 'Invalid user' notice lines
    are not counted - the matching 'Failed ... for invalid user' line is, so
    each attempt is counted once."""
    prev_month = None
    for ln in lines:
        e = parse_line(ln, year)
        if e is not None and not ln[:4].isdigit():
            # syslog timestamps carry no year: a Dec -> Jan jump means New Year
            if prev_month is not None and prev_month - e.ts.month >= 6:
                year += 1
                e = parse_line(ln, year)
            prev_month = e.ts.month
        if e is not None:
            yield e
