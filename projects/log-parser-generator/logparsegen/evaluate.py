"""Safety checks and held-out evaluation of a candidate regex.

The regex is untrusted (LLM output). Static checks are only a first filter; the real
defence is that every match runs in a child process with a per-line wall-clock timeout.
"""
import multiprocessing, re, time
from dataclasses import dataclass, field

MAX_LINE = 4096
# group containing a quantifier, itself repeated without an upper bound: (a+)+ (\w*)* (x+){2,}
# Bounded repeats such as (?:\.\d+){3} are fine and very common (IP addresses).
_NESTED = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)(?:[+*]|\{\d+,\})")
# strings that no real log-format regex should match in full
_PROBES = ["", " ", "x", "\x00\x01", "~!@#$%^&*()_+", "a b c", "1234567890"]


def check_safe(pattern: str) -> None:
    """Raise ValueError if the pattern does not compile, looks ReDoS-prone, or is degenerate."""
    if not pattern.strip():
        raise ValueError("empty pattern")
    if len(pattern) > 2000:
        raise ValueError("pattern too long")
    try:
        rx = re.compile(pattern)
    except re.error as e:
        raise ValueError(f"invalid regex: {e}")
    if _NESTED.search(pattern):
        raise ValueError("nested quantifier (ReDoS risk)")
    if not rx.groupindex:
        raise ValueError("pattern has no named groups (?P<name>...); nothing would be extracted")
    if all(rx.fullmatch(p) for p in _PROBES):
        raise ValueError("pattern matches arbitrary text; it must describe the log format")


@dataclass
class Report:
    total: int = 0
    matched: int = 0
    failures: list = field(default_factory=list)
    slow: int = 0          # lines slower than slow_ms (includes timeouts)
    timeouts: int = 0      # lines whose match was killed at timeout_s
    skipped: int = 0       # lines longer than MAX_LINE, never matched
    fields: list = field(default_factory=list)

    @property
    def coverage(self) -> float:
        return self.matched / self.total if self.total else 0.0


def _worker(pattern, lines, conn):
    rx = re.compile(pattern)
    for line in lines:
        t = time.perf_counter()
        ok = rx.fullmatch(line) is not None
        conn.send((ok, (time.perf_counter() - t) * 1000))
    conn.close()


def _match_all(pattern, lines, timeout_s):
    """Yield (matched, ms, timed_out) per line; a hung match is killed and the rest resumed."""
    ctx = multiprocessing.get_context("fork" if "fork" in multiprocessing.get_all_start_methods() else "spawn")
    i = 0
    while i < len(lines):
        parent, child = ctx.Pipe(duplex=False)
        proc = ctx.Process(target=_worker, args=(pattern, lines[i:], child), daemon=True)
        proc.start()
        child.close()
        try:
            while i < len(lines):
                if not parent.poll(timeout_s):
                    yield False, timeout_s * 1000, True
                    i += 1
                    break
                try:
                    ok, ms = parent.recv()
                except EOFError:
                    raise RuntimeError("regex worker died unexpectedly")
                yield ok, ms, False
                i += 1
        finally:
            proc.kill()
            proc.join()
            parent.close()


def evaluate(pattern: str, lines, slow_ms: float = 50.0, timeout_s: float = 2.0) -> Report:
    check_safe(pattern)
    rx = re.compile(pattern)
    rep = Report(fields=list(rx.groupindex))
    lines = list(lines)
    rep.total = len(lines)
    todo = []
    for line in lines:
        if len(line) > MAX_LINE:
            rep.skipped += 1
            rep.failures.append(line)
        else:
            todo.append(line)
    for line, (ok, ms, timed_out) in zip(todo, _match_all(pattern, todo, timeout_s)):
        if timed_out:
            rep.timeouts += 1
        if ms > slow_ms:
            rep.slow += 1
        if ok:
            rep.matched += 1
        else:
            rep.failures.append(line)
    return rep
