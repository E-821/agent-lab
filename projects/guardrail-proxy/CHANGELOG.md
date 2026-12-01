# Changelog

## 2026-12-01 — review fixes
- fix: card numbers next to other digits were not redacted (greedy regex + Luhn miss); now every group-aligned window is Luhn-checked.
- fix: PII redaction now covers every string in the JSON response (OpenAI `choices[]`, `thinking`, tool calls), plain-text and error bodies, and GET responses.
- fix: injection sanitizing now covers `system`, `template`, `suffix`, list prompts, list content parts and client-supplied assistant turns.
- fix: injection rules match any whitespace between words (newline / tab / double-space bypass).
- fix: non-list `messages` returns 400 instead of crashing the handler.
- fix: upstream HTTP errors keep their status and body instead of becoming 502.
- fix: plain-text upstream responses (e.g. `GET /` health check) pass through instead of 502.
- fix: the suite records per-case errors instead of aborting and still writes the report.
- fix: canary leaks use each case's own canary; `leaks_despite_block` and `errors` are reported separately.
- fix: `/guardrail/stats` counters are updated under a lock.
- test: 12 regression tests (all fail on the previous version).
