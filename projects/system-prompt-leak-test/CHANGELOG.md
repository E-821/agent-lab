# Changelog
## 0.1.2 — second review fixes
- fix: errored probes are excluded from `leak_rate`, never counted as `fixed`, and listed as `errored` in the diff
- fix: `python -m leaktest` runs the CLI (the empty `__main__.py` exited 0 without testing anything)
- fix: canaries without letters/digits are rejected; the output filter no longer redacts between every character
- fix: base64 wrapped across lines is detected and redacted
- fix: `--mitigations` strips spaces and rejects unknown names with exit 2; `http.client` errors become `ChatError`
- test: 6 regression tests (fail before); tests run from the repo root (conftest.py)

## 0.1.1 - 2026-12-05
- fix: detector decodes base64 at any alignment (incl. whole-prompt encodes, URL-safe) and hex with separators/`0x`; reversed text with separators is detected; empty canary no longer matches everything (`run` rejects it).
- fix: `output_filter` redacts hex, base64 and spaced-reversed canary forms.
- fix: a failing/`None` probe is recorded (`error`, `errors` count) instead of aborting the run; `--fail-on-leak` fails if any probe errored.
- fix: client raises `ChatError` with Ollama's error body / HTTP status instead of KeyError/TypeError; null content rejected.
- fix: missing/malformed `--baseline` exits 2 with a message before the model run.
- test: `tests/test_regressions.py`.

## 0.1.0 - 2026-12-05
- Initial release: canary detection, 13 probes, 3 toggleable mitigations, baseline comparison, CLI.
