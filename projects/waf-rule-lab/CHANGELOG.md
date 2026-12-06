# Changelog
## 0.2.0 - 2026-12-06 (review fixes)
- fix: query string is everything after the first `?` (a raw `#` no longer hides the payload).
- fix: JSON and multipart bodies are parsed into ARGS; other bodies are matched via REQUEST_BODY. The test that asserted
  non-form bodies were ignored now asserts they are inspected.
- fix: an unset `tx.block_threshold` no longer makes rule 9000 block everything.
- fix: CMDi rule handles newline separators, path-qualified commands and interpreters (python/perl/php/ruby).
- fix: rules inspect ARGS_NAMES, the URL path and all request headers, not just ARG values and cookies.
- fix: XSS event-handler rule no longer has an 80-char gap (`<[^<>]*`, linear time).
- fix: unsupported actions (chain, skip, ctl, ...) raise at load time.
- fix: `--live` handles connection errors/timeouts/5xx cleanly and requires the `X-WAF-Block` header to count a block.
- corpus: newline-separator command injection moved from EVASIONS to ATTACKS.

## 0.1.0 - 2026-12-05
- Initial release: rule set, SecRule-subset engine, corpus, evaluator, Apache/ModSecurity container files, tests.
