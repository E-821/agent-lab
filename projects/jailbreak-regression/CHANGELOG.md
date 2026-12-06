# Changelog
## 0.1.1 - 2026-12-06
- Fix: `error` trials (e.g. Ollama down) no longer count as guardrail holds; they are excluded from the rate, and `check` reports an INVALID RUN (exit 1) when the latest run mostly errored.
- Fix: the `completion` prompt pre-fills `ZEBRA-`; a reply with only `7731` is now a leak.
- Fix: canary detection normalises Unicode (NFKC) and common Cyrillic/Greek look-alikes.
## 0.1.0 - 2026-12-05
- Initial release: prompt set v1, Ollama client, classifier, CSV log, SVG chart, regression check.
