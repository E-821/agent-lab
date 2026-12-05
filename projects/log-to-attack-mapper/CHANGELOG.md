# Changelog
## 0.1.2 — second review fixes
- fix: the untrusted-data fence uses a random per-call tag (`<event-…>`), so a log line containing `</event>` can't close it
- fix: the first JSON object in the model reply is the answer and must have top-level `mappings` (nested ones are rejected)
- fix: event text and model output are escaped before printing (no terminal escape-sequence injection)
- fix: CSV and catalog use UTF-8 explicitly; custom catalogs are validated (id/name/hint, ID format) and bad ones exit 2
- fix: `--min-conf` compares the model's unrounded confidence; entries without a string id are reported clearly; bool confidence → 0
- docs: example output regenerated with the current code (real gpt-oss:20b run); CLI `--help` has a description; tests run from the repo root

## 0.1.0 - 2026-12-05
- Initial release: catalog, LLM mapper, validation, CSV output, offline baseline, tests.

## 0.1.1 - 2026-12-05
Fixes from independent review:
- NaN/inf model confidence is now 0.0 instead of 1.0.
- Empty CSV cells no longer become a stray `'`.
- CLI summary honours `--min-conf` and reports errors separately (`summarize`).
- JSON extraction uses `raw_decode` (trailing prose with braces is fine); non-dict replies or replies without `mappings` are errors instead of silently benign.
- `load_logs` no longer drops `#` lines, splits only on `\n`, and tolerates non-UTF-8 bytes.
