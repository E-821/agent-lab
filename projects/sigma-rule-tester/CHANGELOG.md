# Changelog

## 0.1.1 - 2026-12-06
- Fix: empty selection maps raise RuleError (previously matched every event / suppressed all in filters).
- Fix: list-valued fields match per element (previously stringified, bypassing `not filter`).
- Fix: flat dotted keys (`"a.b"`) resolve, including mixed flat/nested layouts.
- Fix: keyword selections search values (Unicode-safe), not `json.dumps` text or key names.
- Fix: one bad log file/line no longer aborts the run; errors are listed and the CLI exits 1. `load_logs(path, errors=None)` collects them.
- Fix: regex `$` no longer matches before a trailing newline; `equals` wildcards only treat `*`/`?` specially (`[..]` literal).

## 0.1.0 - 2026-12-05
- Initial release: rule parser, condition AST, engine, CLI, JSON/CSV output.
