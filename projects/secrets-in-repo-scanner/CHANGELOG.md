# Changelog
## 0.1.1 - 2026-12-06
Fixes from independent review:
- generic-password now matches `DB_PASSWORD="..."`, `"password": "..."`; placeholder filter no longer hides `your-real-...`/`<...>` values.
- AWS AGPA/AIDA/AROA keys no longer dropped by the keyword prefilter; added `github_pat_` rule; private-key matches ENCRYPTED/PKCS#8 variants.
- No more silent bypasses: long lines are windowed, NUL/UTF-16 files are decoded, build/dist/*.lock/large files are scanned, remaining skips are reported.
- Entropy detector no longer ignores tokens with 3+ slashes.
- CLI exits 2 with a clean message for a bad scan path or invalid/missing gitleaks.toml; warns about gitleaks rules that cannot be loaded.
- Test change: `test_repo_scan_skips_git_and_binary` asserted that a NUL-prefixed file is skipped (the bypass itself); it now asserts it is scanned.
## 0.1.0 - 2026-12-06
- Initial release: built-in rules, entropy detection, Gitleaks TOML cross-check, redacted CLI/JSON output.
