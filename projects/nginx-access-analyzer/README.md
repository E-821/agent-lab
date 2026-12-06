# nginx-access-analyzer

Stdlib-only CLI that parses an Nginx *combined* access log and writes a Markdown report of
**suspected scanners**, **404 flood sources / hotspots**, and **top user agents**.

## Why it matters
Reconnaissance (directory brute-forcing, sqlmap, probes for `.env`/`.git`) shows up in access logs
long before an exploit does. Cheap log triage catches it early.

## Architecture
```mermaid
flowchart LR
  L[access.log] --> P[parser.py regex] --> A[analyzer.py]
  A -->|UA signatures + sensitive paths| S[scanners]
  A -->|sliding window per IP| F[404 floods]
  A --> U[top UAs]
  S & F & U --> R[report.py Markdown]
```

## Usage
```
make test
make run                                   # generates synthetic sample.log, prints report
python3 -m nginx_analyzer.cli access.log --out report.md --flood-threshold 20 --window 60
```

Detection: UA signature list, empty UA, sensitive-path probes, and a sliding-window count of 404s
per IP. Log-derived text is escaped in the report (UAs are attacker-controlled: Markdown/HTML/terminal escapes).

## Example output (from `make run`, synthetic data, first lines)
```markdown
# Nginx Access Log Report

- Lines parsed: 285 (malformed/skipped: 1)
- Potential scanners: 3
- 404 flood sources: 1

## Potential scanners

| IP | Requests | Probes | Reasons | User agents |
|---|---|---|---|---|
| 203.0.113.7 | 80 | 0 | directory brute-forcer | gobuster/3.6 |
| 203.0.113.9 | 4 | 3 | SQL injection tool, probes sensitive paths | sqlmap/1.7 |
| 192.0.2.50 | 1 | 0 | empty user agent | - |

## 404 hotspots

**Flood sources** (many 404s in a short window):

| IP | Peak 404s / window | Total 404s |
|---|---|---|
| 203.0.113.7 | 80 | 80 |
```

## Limitations
UA strings are trivially spoofed; generic clients (curl, python-requests) are flagged as lower-confidence signals.
Only the combined format is supported; no IP reputation or GeoIP.
