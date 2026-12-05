# Changelog
## 0.1.1 - 2026-12-05
- fix: detector decodes base64 at any alignment (incl. whole-prompt encodes, URL-safe) and hex with separators/`0x`; reversed text with separators is detected; empty canary no longer matches everything (`run` rejects it).
- fix: `output_filter` redacts hex, base64 and spaced-reversed canary forms.
- fix: a failing/`None` probe is recorded (`error`, `errors` count) instead of aborting the run; `--fail-on-leak` fails if any probe errored.
- fix: client raises `ChatError` with Ollama's error body / HTTP status instead of KeyError/TypeError; null content rejected.
- fix: missing/malformed `--baseline` exits 2 with a message before the model run.
- test: `tests/test_regressions.py`.

## 0.1.0 - 2026-12-05
- Initial release: canary detection, 13 probes, 3 toggleable mitigations, baseline comparison, CLI.
