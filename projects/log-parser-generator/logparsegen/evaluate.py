"""Safety checks and held-out evaluation of a candidate regex."""
import re, time
from dataclasses import dataclass, field

MAX_LINE = 4096
# nested quantifier such as (a+)+ , (.*)* , (\w+)*  -> catastrophic backtracking risk
_NESTED = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*{]")


def check_safe(pattern: str) -> None:
    """Raise ValueError if the pattern does not compile or looks ReDoS-prone."""
    if not pattern.strip():
        raise ValueError("empty pattern")
    try:
        re.compile(pattern)
    except re.error as e:
        raise ValueError(f"invalid regex: {e}")
    if _NESTED.search(pattern):
        raise ValueError("nested quantifier (ReDoS risk)")
    if len(pattern) > 2000:
        raise ValueError("pattern too long")


@dataclass
class Report:
    total: int = 0
    matched: int = 0
    failures: list = field(default_factory=list)
    slow: int = 0
    fields: list = field(default_factory=list)

    @property
    def coverage(self) -> float:
        return self.matched / self.total if self.total else 0.0


def evaluate(pattern: str, lines, slow_ms: float = 50.0) -> Report:
    check_safe(pattern)
    rx = re.compile(pattern)
    rep = Report(fields=list(rx.groupindex))
    for line in lines:
        rep.total += 1
        t = time.perf_counter()
        m = rx.fullmatch(line[:MAX_LINE]) if len(line) <= MAX_LINE else None
        if (time.perf_counter() - t) * 1000 > slow_ms:
            rep.slow += 1
        if m:
            rep.matched += 1
        else:
            rep.failures.append(line)
    return rep
