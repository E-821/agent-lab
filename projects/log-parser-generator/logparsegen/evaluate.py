"""Safety checks and held-out evaluation of a candidate regex.

The regex is untrusted (LLM output). Static checks are only a first filter; the real
defence is that every match runs in a child process with a per-line wall-clock timeout.
"""
import multiprocessing, re, time
from dataclasses import dataclass, field

try:  # Python 3.11+
    from re import _parser as _sre, _constants as _c
except ImportError:  # pragma: no cover
    import sre_parse as _sre, sre_constants as _c

MAX_LINE = 4096
MAX_TIMEOUTS = 3  # after this many killed matches, remaining lines count as failures (bounded runtime)
# strings that no real log-format regex should match in full
_PROBES = ["", " ", "x", "\x00\x01", "~!@#$%^&*()_+", "a b c", "1234567890"]
_REPEATS = {_c.MAX_REPEAT, _c.MIN_REPEAT} | ({_c.POSSESSIVE_REPEAT} if hasattr(_c, "POSSESSIVE_REPEAT") else set())


def _risky(items, in_unbounded=False) -> bool:
    """Walk the parsed regex: an unbounded repeat whose body holds another unbounded repeat or an
    alternation ((a+)+, ((a+))+, (?:\S|\S)*) can backtrack exponentially. Character classes such
    as [+-] are IN nodes, not repeats, so (?:[+-]\d)+ is fine; bounded repeats like {3} are fine."""
    for op, av in items:
        if op in _REPEATS:
            lo, hi, sub = av
            unbounded = hi == _c.MAXREPEAT
            if in_unbounded and unbounded:
                return True
            if _risky(sub, in_unbounded or unbounded):
                return True
        elif op == _c.BRANCH:
            if in_unbounded and len(av[1]) > 1:
                return True
            if any(_risky(b, in_unbounded) for b in av[1]):
                return True
        elif op == _c.SUBPATTERN:
            if _risky(av[-1], in_unbounded):
                return True
        elif op in (_c.ASSERT, _c.ASSERT_NOT):
            if _risky(av[1], in_unbounded):
                return True
        elif op == getattr(_c, "ATOMIC_GROUP", None):
            if _risky(av, in_unbounded):
                return True
    return False


def check_safe(pattern: str, timeout_s: float = 2.0) -> None:
    """Raise ValueError if the pattern does not compile, looks ReDoS-prone, or is degenerate.
    Probe matches run in the timeout-protected child process too (the pattern is untrusted)."""
    if not pattern.strip():
        raise ValueError("empty pattern")
    if len(pattern) > 2000:
        raise ValueError("pattern too long")
    try:
        rx = re.compile(pattern)
    except re.error as e:
        raise ValueError(f"invalid regex: {e}")
    if _risky(_sre.parse(pattern)):
        raise ValueError("nested unbounded repeat or alternation (ReDoS risk)")
    if not rx.groupindex:
        raise ValueError("pattern has no named groups (?P<name>...); nothing would be extracted")
    hits = 0
    for ok, _ms, timed_out in _match_all(pattern, _PROBES, timeout_s):
        if timed_out:
            raise ValueError("pattern is too slow on short probe strings (ReDoS risk)")
        hits += ok
    if hits >= (len(_PROBES) - 1) / 2:  # catch-alls like .+ / \S.* / [^\n]+ match most probes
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


def evaluate(pattern: str, lines, slow_ms: float = 50.0, timeout_s: float = 2.0,
             max_timeouts: int = MAX_TIMEOUTS) -> Report:
    check_safe(pattern, timeout_s)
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
    done = 0
    for line, (ok, ms, timed_out) in zip(todo, _match_all(pattern, todo, timeout_s)):
        done += 1
        if timed_out:
            rep.timeouts += 1
            if rep.timeouts >= max_timeouts:  # pathological: stop instead of N x timeout_s
                rep.failures.append(line)
                rep.skipped += len(todo) - done
                rep.failures.extend(todo[done:])
                break
        if ms > slow_ms:
            rep.slow += 1
        if ok:
            rep.matched += 1
        else:
            rep.failures.append(line)
    return rep
