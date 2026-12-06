# Changelog
## 0.2.0 - 2026-12-06
Fixes from independent review:
- Infinity/1e400/bool/fractional model ids no longer abort a chunk (strict id parsing).
- Model/network failures and unusable replies now warn on stderr instead of silently using rules.
- Evidence must be a >= 8 char slice of the event message.
- Rules: whitespace-tolerant phrases, any shell in sudo COMMAND=, root-login source parsed as an IP (fixes `10.evil.example.com` miss and `::1` false positive).
- Log body is HTML-escaped in the prompt so `</logs>` cannot break the fence.
- `--batch` must be >= 1; unreadable input / unwritable `--out` give clean errors (exit 2).
- Regenerated `examples/summary_offline.md` (the committed copy predated the earlier sudo/ufw rule fix).

## 0.1.0 - 2026-12-05
- Initial release: syslog parser, Ollama classifier with validation, rule floor/fallback, Markdown renderer, CLI.
