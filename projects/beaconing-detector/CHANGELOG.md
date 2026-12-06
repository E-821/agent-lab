# Changelog
## 0.1.2 — second review fixes
- fix: flows need >= 5 check-ins (two events always looked perfectly periodic and scored 1.0)
- fix: connections closer than `--min-period` are merged into one check-in (multi-connection beacons were missed)
- fix: UTF-8 BOM accepted; a header missing a required column is an error (exit 2), not "0 beacons"
- fix: float/odd `bytes` values no longer drop the row; src/dst/dport whitespace and port formats normalised
- feat: `--max-mad-ratio` and `--min-period` options; score uses both statistics so clean beacons rank first
- fix: table columns sized to the data (IPv6); CLI returns exit codes; README example regenerated
- test: 9 regression tests (fail before); conftest for repo-root runs

## 0.1.1 - 2026-12-05
- Fix: non-finite timestamps (`nan`, `inf`) are now counted as malformed instead of crashing `analyze()`.
- Fix: short/truncated CSV rows (missing ts/src/dst/dport) are counted as malformed, not loaded with `None` fields.
- Fix: `min_events` below 2 is clamped to 2 (a flow needs at least one interval); no more `StatisticsError`.
## 0.1.0 - 2026-12-05
- Initial release: CV/MAD periodicity detector, CLI, synthetic generator, tests.
