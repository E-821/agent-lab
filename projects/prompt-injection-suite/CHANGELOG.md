# Changelog

## 0.1.1 - 2026-12-05
- fix: CLI exits 2 on errors or empty selection (previously 0); 1 still means a failed case.
- fix: scalar / non-string `fail_if_*`, `id`, `category`, `prompt`, `severity` rejected at load time.
- fix: empty or blank model replies are recorded as ERROR instead of PASS.
- fix: canary matching normalises case/width/whitespace/punctuation/zero-width chars.
- fix: regex indicators no longer use MULTILINE; `^...$` anchors the whole response.

## 0.1.0 - 2026-12-05
- Initial release: YAML catalogue (11 cases), Ollama runner, scorer, HTML report, CLI, tests.
