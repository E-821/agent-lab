# waf-rule-lab — a mini WAF rule set, measured

A compact ModSecurity-style rule set (SQLi, XSS, command injection, path traversal, scanner UAs) with
**anomaly scoring**, plus a harness that replays DVWA-shaped malicious and benign traffic and reports
blocked attacks versus false positives.

## Why it matters
A WAF is only useful if you know both numbers: how much attack traffic it stops *and* how much legitimate
traffic it breaks. This lab makes both measurable in seconds, and lists the payloads that still get through.

## Architecture
```mermaid
flowchart LR
  C[corpus.py: 28 attacks + 39 benign] --> E[evaluate.py]
  R[rules/mini-waf.conf] --> P[engine.py: SecRule subset]
  E -->|offline| P --> M[metrics]
  E -->|--live localhost:8080| A[Apache + ModSecurity container] --> D[(DVWA)]
  A -->|403 = blocked| M
```
* `rules/mini-waf.conf` is real ModSecurity v2 syntax. Each rule adds to `tx.anomaly_score`; rule 9000 denies (403) at
  `tx.block_threshold` (5). Weak signals (a trailing `-- `, +3) don't block alone, but combine with others.
* `waf/engine.py` interprets a subset (ARGS, cookies, headers, body; `@rx/@contains/@ge/@gt`; common transforms) so rules
  are unit-testable offline. It is **not** ModSecurity: regex dialect (Python `re` vs PCRE) and phase handling differ.
* `docker/` fronts the lab's `dvwa` host with Apache + `libapache2-mod-security2`.

## Usage
```
make test          # 83 offline tests
make run           # offline evaluation incl. known-evasion probes
make live          # needs Docker and a running `dvwa` container on network $LAB_NETWORK
```
`--live` only sends traffic to `localhost`, `127.0.0.1`, `dvwa`, `juice-shop`.

## Example output (`make run`, captured)
```
Attacks blocked : 28/28  (100.0%)
False positives : 0/39  (0.0%)
  sqli      10/10
  xss       8/8
  cmdi      7/7
  traversal 3/3
Known-evasion probes blocked: 0/5 (expected 0 - documented limits)
```

## Honest caveats
* **100% / 0% is on a corpus written alongside the rules** — it shows the rules work as designed, not that they generalise.
  While building it the first run missed two payloads: one was a corpus bug (an unencoded `&&` splits the query string),
  the other a +3 "stacked query" score under the threshold, fixed by splitting rule 1005/1006.
* The 5 probes in `EVASIONS` bypass the rules (blind SQLi without a tautology, `IN` tautology, newline command separator,
  `${IFS}`-style obfuscation, a non-JS phishing link). Tests assert they still bypass, so improving a rule forces a doc update.
* The Docker/Apache path (`make live`) was written but **not run** in the build sandbox (no Docker); only the Python
  engine was executed. Verify with `make live` and compare against the offline numbers — differences point to regex-dialect issues.
* Benign cases include tricky ones (`O'Brien`, "select a union", `cat food`, harmless `<b>`), but 39 requests is a small sample.
