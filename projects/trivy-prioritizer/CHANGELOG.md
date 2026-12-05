# Changelog
## 0.1.0 - 2026-12-05
- Initial release: Trivy parsing, EPSS enrichment, scoring, remediation hints, table/json/csv, CI gate.

## 0.1.1 - 2026-12-05
Fixes from independent review:
- EPSS loader handles FIRST's `#model_version` comment line and UTF-8 BOM; wrong header is now an error (exit 2) instead of silently disabling EPSS.
- EPSS/percentile/CVSS values that are nan, inf or out of range are rejected (previously NaN scores bypassed `--fail-above`).
- Wrongly-typed Trivy fields raise ValueError (exit 2) instead of AttributeError tracebacks (exit 1).
- `"Results": null` is treated as an empty report; separator-only `FixedVersion` is treated as "no fix".
