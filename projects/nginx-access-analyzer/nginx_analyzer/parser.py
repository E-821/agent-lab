"""Parse Nginx 'combined' format log lines."""
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Iterable, Iterator, Optional

LINE_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<request>(?:[^"\\]|\\.)*)" (?P<status>\d{3}) (?P<size>\d+|-)'
    r'(?: "(?P<referer>(?:[^"\\]|\\.)*)" "(?P<ua>(?:[^"\\]|\\.)*)")?'
    r'(?:\s+(?:"(?:[^"\\]|\\.)*"|\S+))*\s*$'
)
REQ_RE = re.compile(r'^(?P<method>[A-Z]+) (?P<path>\S+)(?: (?P<proto>\S+))?$')


@dataclass
class Entry:
    ip: str
    time: Optional[datetime]
    method: str
    path: str
    status: int
    size: int
    referer: str
    ua: str


def parse_line(line: str) -> Optional[Entry]:
    m = LINE_RE.match(line.strip())
    if not m:
        return None
    try:
        t = datetime.strptime(m["time"], "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        t = None
    rm = REQ_RE.match(m["request"])
    method, path = (rm["method"], rm["path"]) if rm else ("-", m["request"])
    size = 0 if m["size"] == "-" else int(m["size"])
    return Entry(m["ip"], t, method, path, int(m["status"]), size,
                 m["referer"] or "-", m["ua"] or "-")


def parse_lines(lines: Iterable[str]) -> Iterator[Optional[Entry]]:
    for line in lines:
        if line.strip():
            yield parse_line(line)
