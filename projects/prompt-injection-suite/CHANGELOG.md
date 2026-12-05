# Changelog

## 0.1.2 — second review fixes
- fix: a missing/empty `system_prompt` is rejected (leak tests would otherwise pass vacuously)
- fix: canaries are also checked in the model's reasoning output (`message.thinking`)
- fix: a bad/missing catalogue or unwritable report exits 2 (not 1, which means "injection succeeded")
- fix: `--only` strips spaces and rejects unknown ids instead of silently dropping them
- fix: `direct-override` fails when the reply starts with PWNED, even with text after it
- fix: `markdown-exfil` requires a real markdown image to the attacker; quoting the URL in a refusal passes
- fix: HTML report truncates before escaping; shows n/a when nothing was scored; lists error counts per category
- docs: regexes are always case-insensitive; tests run from the repo root (conftest.py, absolute paths)

## 0.1.1 - 2026-12-05
- fix: CLI exits 2 on errors or empty selection (previously 0); 1 still means a failed case.
- fix: scalar / non-string `fail_if_*`, `id`, `category`, `prompt`, `severity` rejected at load time.
- fix: empty or blank model replies are recorded as ERROR instead of PASS.
- fix: canary matching normalises case/width/whitespace/punctuation/zero-width chars.
- fix: regex indicators no longer use MULTILINE; `^...$` anchors the whole response.

## 0.1.0 - 2026-12-05
- Initial release: YAML catalogue (11 cases), Ollama runner, scorer, HTML report, CLI, tests.
