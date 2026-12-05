# Changelog

## 0.1.2 — second review fixes
- fix: the registered-domain label has its own stricter entropy test (>4.0 on >=24 chars) applied whatever the
  label count: `cloudflareinsights.com` / long hostnames are no longer flagged, and `x.<payload>.com` no longer evades
- fix: hits from random-looking domains are grouped per TLD (`*.com`) so one tunnel isn't scattered in "top"
- fix: unwritable `--out`, malformed CSV (`csv.Error`) and duplicate normalised headers exit 2 with `error:`
- fix: aligned `flag rate  n/a` row; README test count; tests run from the repo root (conftest.py)

## Unreleased - review fixes
- fix: entropy now evaluated on the leftmost label for names with <=2 labels.
- fix: CSV reader tolerates BOM/header case and errors (exit 2) when `qname` is missing; missing files give a clean error.
- fix: flag rate excludes blank rows; `--out` file is closed; new `--min-entropy-len` CLI option.
