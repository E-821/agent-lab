# SSH brute-force detector

Parses an OpenSSH `auth.log`, finds **brute force** (many failures from one source) and **password spraying** (one source, many usernames), and flags **successful logins that follow an attack**. Emits alerts as JSON and a per-source summary as CSV. Standard library only.

## Why it matters
Exposed SSH is hit constantly. Classic brute force is loud; low-and-slow spraying (one password across many accounts) deliberately stays under per-account lockout thresholds, so you must correlate by *source* across usernames. The most important signal is a success after a burst of failures — that is a probable compromise.

## Architecture
```mermaid
flowchart LR
  L[auth.log] --> P[parser.py<br/>regex -> Event]
  P --> D[detector.py<br/>per host+IP sliding window]
  D --> J[alerts.json]
  D --> S[summarize] --> C[summary.csv]
  G[generate.py<br/>synthetic log] -.-> L
```

## Detection rules (all configurable)
| Alert | Condition (per host + source IP, within `--window` s) |
|---|---|
| `brute_force` | ≥ `--threshold` failures (default 10 / 300 s) |
| `password_spray` | ≥ `--spray-users` distinct usernames (default 5) with ≥ `--spray-min-fails` failures (default 5) |
| `successful_login_after_attack` | `Accepted` login within one window of an alert |

Repeat alerts of one kind for the same source are suppressed for one window. Spray alerts use `username: "*"`.

## Usage
```
make test
make run          # generates sample_auth.log and analyses it
python3 -m sshbf.detector /var/log/auth.log --json alerts.json --csv summary.csv \
    --window 300 --threshold 10 --spray-users 5 --spray-min-fails 5 --year 2026
```
Syslog timestamps have no year; pass `--year` for the year of the first line; a Dec→Jan jump advances the year automatically, and Feb 29 lines are kept (a leap year is assumed if `--year` isn't one). ISO-8601 timestamps also work; offsets are converted to UTC (naive/syslog times are taken as-is, so don't mix zones across sources without offsets). The source is a validated IP (or a hostname if sshd logged one); malformed addresses are skipped, and the *last* `from <ip> port N` on a line wins so usernames can't spoof the source. Unreadable input or unwritable output → exit 2.

## Example output (from `make run`, synthetic data, documentation-range IPs)
```
parsed 78 events, 5 alerts
```
`summary.csv`:
```
host,source_ip,alerts,types,max_failures,max_distinct_users,first_seen,last_seen
web01,198.51.100.23,2,brute_force|successful_login_after_attack,10,1,2026-12-05T04:20:45,2026-12-05T04:21:10
web01,198.51.100.7,1,brute_force,10,1,2026-12-05T03:10:18,2026-12-05T03:10:18
web01,203.0.113.99,2,brute_force|password_spray,10,10,2026-12-05T03:51:20,2026-12-05T03:53:00
```
First alert in `alerts.json`:
```json
{"type": "brute_force", "host": "web01", "source_ip": "198.51.100.7", "username": "root",
 "timestamp": "2026-12-05T03:10:18", "failures": 10, "distinct_users": 1, "window_seconds": 300}
```
(`203.0.113.99` trips both rules because 12 users × 1 attempt exceeds the brute-force count too.)

## Limitations
Per-IP only (a distributed botnet with one attempt per IP is missed); no GeoIP/allowlist; a NAT'd office with many typos can look like a spray — tune thresholds. Log lines are untrusted input: usernames are attacker-controlled and only ever treated as data.
