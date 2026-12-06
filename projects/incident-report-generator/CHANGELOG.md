# Changelog
## 0.1.2 — second review fixes
- fix: over the 400-line prompt cap, every line with an indicator is still sent to the model (attacks late in a log were invisible to it)
- fix: offline impact/root cause are worded by evidence (attempt vs. proven DB execution vs. probing) instead of always claiming execution
- fix: syslog-style lines get a real source name (`web01 mysqld`, not `Dec  5 02`)
- fix: clearer error for a wrongly typed `remediation`

## 0.1.0 — 2026-12-05
- Initial release: fact extraction, LLM narrative with validation + offline fallback, escaped markdown renderer, reference comparison, tests.

## 0.1.1 — 2026-12-05 (review fixes)
- Detection: repeated URL-decoding, SQL comment stripping, numeric tautologies, any-parameter quote probe, `<tag on*=` XSS; scanner UA matched only on the User-Agent; non-standard methods (`M-SEARCH`, lowercase) and unparseable lines are still scanned.
- Offline narrative no longer asserts an attack when no indicators exist (LOW, "no incident confirmed").
- Ollama error bodies and missing `response` are reported with the real message.
- Invalid model severity now triggers fallback (was silently MEDIUM); model severity is floored by deterministic facts.
- compare: IP facts match whole addresses, not substrings.
- CLI: write/reference errors return exit 2 with a message; reference read before output; files closed.
