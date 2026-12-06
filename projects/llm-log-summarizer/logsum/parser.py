"""Parse RFC3164-style syslog lines ("Dec  5 03:12:44 host proc[pid]: msg")."""
import re
from dataclasses import dataclass

LINE_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)


@dataclass
class Event:
    id: int
    raw: str
    timestamp: str = ""
    host: str = ""
    process: str = ""
    message: str = ""


def parse_lines(lines):
    """Yield Events; unparseable non-empty lines are kept with raw text only."""
    n = 0
    for line in lines:
        line = line.rstrip("\r\n")
        if not line.strip():
            continue
        n += 1
        m = LINE_RE.match(line)
        if m:
            yield Event(n, line, m["ts"], m["host"], m["proc"], m["msg"])
        else:
            yield Event(n, line, message=line)
