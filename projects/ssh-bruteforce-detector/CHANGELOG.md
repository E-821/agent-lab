# Changelog
## 0.1.1 - 2026-12-06
- Fix: usernames containing "from <ip>" could spoof the attributed source IP.
- Fix: Feb 29 lines dropped in non-leap `--year`; Dec->Jan year rollover now handled.
- Fix: ISO-8601 offsets converted to UTC rather than discarded.
- Fix: source addresses validated (ipaddress); hostnames accepted, garbage rejected; IPv6 zone ids kept.
- Fix: unwritable --json/--csv path exits 2 with a message instead of a traceback.
- Add: `--spray-min-fails` CLI option.

## 0.1.0 - 2026-12-05
- Initial release: parser, windowed brute-force/spray/compromise detection, JSON+CSV output, synthetic generator, tests.
