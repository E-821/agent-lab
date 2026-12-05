# Changelog

## Unreleased - review fixes
- fix: entropy now evaluated on the leftmost label for names with <=2 labels.
- fix: CSV reader tolerates BOM/header case and errors (exit 2) when `qname` is missing; missing files give a clean error.
- fix: flag rate excludes blank rows; `--out` file is closed; new `--min-entropy-len` CLI option.
