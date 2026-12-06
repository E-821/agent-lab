# Changelog
## 0.1.2 — second review fixes
- fix: CRLF log files (trailing `\r` made every line fail)
- fix: Ollama's error text is shown for 4xx/5xx replies (e.g. model not found)
- fix: probe matches run in the timeout-protected child; a slow probe rejects the pattern
- fix: catch-all patterns (`.+`, `\S.*`, `[^\n]+`) are rejected
- fix: ReDoS check walks the parsed regex (catches `((a+))+`, `(?:(a+)|b)+`, alternation in repeats; allows `(?:[+-]\d)+`)
- fix: any fence info string (```py, ```text, ```regexp) is skipped; a crashed regex worker is fed back as a rejection
- fix: offline baseline tokenizes on any whitespace ("Dec  9" / "Dec 10"); evaluation stops after 3 timeouts
- test: 10 regression tests (fail before); conftest for repo-root runs; README output fields

## 0.1.1 - 2026-12-05
- Fix: matches run in a child process with a per-line timeout (`timeout_s`, default 2s); hung lines are killed and counted as `timeouts`/failures.
- Fix: nested-quantifier heuristic no longer rejects bounded repeats like `\d+(?:\.\d+){3}`.
- Fix: Ollama error/non-JSON/odd bodies raise `RuntimeError` with the real message.
- Fix: CLI handles missing files, `--train`/`--rounds` < 1, and baseline/validation errors without tracebacks.
- Fix: patterns with no named groups or that match arbitrary text are rejected; over-long lines reported as `skipped`.
- Fix: `extract_regex` skips prose preambles, accepts inline backticks, keeps multi-line `(?x)` patterns whole.
## 0.1.0 - 2026-12-05
- Initial release: LLM regex generation with repair loop, ReDoS heuristic, held-out evaluation, offline baseline, CLI.
