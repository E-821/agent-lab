# Changelog
## 0.1.1 - 2026-12-05
- Fix: matches run in a child process with a per-line timeout (`timeout_s`, default 2s); hung lines are killed and counted as `timeouts`/failures.
- Fix: nested-quantifier heuristic no longer rejects bounded repeats like `\d+(?:\.\d+){3}`.
- Fix: Ollama error/non-JSON/odd bodies raise `RuntimeError` with the real message.
- Fix: CLI handles missing files, `--train`/`--rounds` < 1, and baseline/validation errors without tracebacks.
- Fix: patterns with no named groups or that match arbitrary text are rejected; over-long lines reported as `skipped`.
- Fix: `extract_regex` skips prose preambles, accepts inline backticks, keeps multi-line `(?x)` patterns whole.
## 0.1.0 - 2026-12-05
- Initial release: LLM regex generation with repair loop, ReDoS heuristic, held-out evaluation, offline baseline, CLI.
