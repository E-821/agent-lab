# Incident Report Generator

Turns the raw logs of one lab attack (e.g. a DVWA SQL-injection run) into a hand-off-ready incident report
(Executive Summary, Timeline, Affected Assets, IOCs, Root Cause, Impact, Remediation).

## Why it matters
Writing the report is the part of IR that gets skipped. Here the **facts** (timeline, attacker IPs, assets)
are extracted deterministically, and the LLM only writes the **narrative**. That limits hallucination, and
since logs are attacker-controlled, the model input and output are both treated as untrusted.

## Architecture
```mermaid
flowchart LR
  L[raw logs] --> F[regex fact extraction]
  F --> T[timeline / IPs / assets]
  L --> P[fenced prompt, random nonce]
  P --> M[Ollama]
  M --> V[schema validation]
  V -->|invalid / down| O[offline rule narrative]
  V --> R[renderer, markdown-escaped]
  O --> R
  T --> R
  R --> OUT[report.md] --> C[compare vs reference]
```

## Usage
```
pip install -r requirements.txt
make test
make run          # offline, no model
make run-llm      # uses OLLAMA_URL / OLLAMA_MODEL (default http://ollama.internal:11434, gpt-oss:20b)
make compare      # section + key-fact coverage vs data/reference_report.md
```
If the model is unreachable or returns invalid JSON, the tool warns on stderr and falls back to the offline narrative.

## Safety properties
- Prompt fence uses a per-call random tag; logs are declared data-only.
- LLM JSON is schema-validated (enum severity, capped strings); invalid output (including an unknown severity) triggers fallback with a warning. A model severity below what the deterministic indicators imply (e.g. LOW for SQL injection) is raised to that floor, with a warning.
- Ollama error bodies (e.g. model not found) are surfaced in the warning; a log with no indicators yields a LOW, "no incident confirmed" report rather than an invented attack.
- Rendered text is escaped (pipes, HTML, brackets, control characters), so log lines or model output can't break the table or inject HTML/ANSI.
- Timeline, IPs and assets never come from the model.

## Example output
Offline run (`make compare`), executive summary excerpt:
```
## Executive Summary

SQL injection attack against the lab web application from 172.18.0.1; 10 log events reviewed, 6 indicator types seen.

## Timeline
section coverage 100%, fact coverage 100%
```
A live run with `gpt-oss:20b` on the same log (real output) produced:
> An automated SQL injection attack was detected against the DVWA application. The attacker, originating from 172.18.0.1, used sqlmap to probe the /dvwa/vulnerabilities/sqli endpoint ... executing UNION SELECT queries that could expose user credentials and database version information.

Root cause: "The application concatenates user-supplied input directly into SQL statements without proper sanitization..." — section coverage 100%, fact coverage 100% against the reference.

## Limits
Indicators run on the URL after repeated decoding (double encoding) with SQL `/**/` comments treated as whitespace; the scanner signature is matched only against the User-Agent. Lines that don't parse as access logs are still scanned for payloads (but no attacker IP can be attributed). Regex heuristics are still bypassable by determined obfuscation. Regex indicators cover SQLi/XSS/traversal/scanner UAs in Apache access logs plus DB error lines; the sample data is synthetic. Logs are truncated to 400 lines in the prompt.
