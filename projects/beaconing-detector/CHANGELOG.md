# Changelog
## 0.1.1 - 2026-12-05
- Fix: non-finite timestamps (`nan`, `inf`) are now counted as malformed instead of crashing `analyze()`.
- Fix: short/truncated CSV rows (missing ts/src/dst/dport) are counted as malformed, not loaded with `None` fields.
- Fix: `min_events` below 2 is clamped to 2 (a flow needs at least one interval); no more `StatisticsError`.
## 0.1.0 - 2026-12-05
- Initial release: CV/MAD periodicity detector, CLI, synthetic generator, tests.
