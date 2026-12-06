# Changelog
## 0.1.0 - 2026-12-05
- Initial release: parser, scanner/404-flood detection, Markdown report, synthetic log generator.

## 0.1.1 - 2026-12-06
Fixes from independent review:
- Probe detection now percent-decodes paths (repeatedly) so `%2e%2e/`, `/.%65nv`, double-encoding no longer evade it.
- Parser accepts extra trailing fields after the user agent (e.g. `$http_x_forwarded_for`, request time).
- CLI: `--window`/`--flood-threshold` < 1 give `error:` and exit 2 (`analyze` raises `ValueError`); `--out` write errors are handled the same way.
- Scanner UA signatures match on alphanumeric word boundaries (`Hydrabad`, `Dirbrowser` no longer flagged).
- 404 flood: unparseable-timestamp 404s are added to the timed peak instead of being ignored for mixed IPs.
