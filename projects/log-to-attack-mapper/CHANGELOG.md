# Changelog
## 0.1.0 - 2026-12-05
- Initial release: catalog, LLM mapper, validation, CSV output, offline baseline, tests.

## 0.1.1 - 2026-12-05
Fixes from independent review:
- NaN/inf model confidence is now 0.0 instead of 1.0.
- Empty CSV cells no longer become a stray `'`.
- CLI summary honours `--min-conf` and reports errors separately (`summarize`).
- JSON extraction uses `raw_decode` (trailing prose with braces is fine); non-dict replies or replies without `mappings` are errors instead of silently benign.
- `load_logs` no longer drops `#` lines, splits only on `\n`, and tolerates non-UTF-8 bytes.
