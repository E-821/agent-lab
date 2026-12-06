# Learning notes

## How it works
Each line is matched with a regex into fields (IP, time, request, status, referer, UA). The analyzer
flags a client as a possible scanner if its UA matches a known tool, is empty, or it requests
sensitive paths (`/.env`, `/.git/`, `wp-login`). For 404s it keeps timestamps per IP and slides a
window (default 60s) to find the peak burst (404s with unreadable timestamps are added to the peak, conservatively); bursts ≥ threshold are floods. The report escapes
log text because attackers control the User-Agent.

## Key security concept
Reconnaissance detection through log analysis, and treating log data as untrusted input
(log/report injection).

## Interview questions
1. **Why use a sliding window rather than total 404 count per IP?** Totals mix slow, benign
   broken links accumulated over days with real bursts; a window measures rate, which is what scanning looks like.
2. **Can UA-based detection be bypassed?** Yes, UAs are client-supplied; so combine with behaviour
   (404 rate, sensitive paths) and, ideally, rate limiting/WAF and IP reputation.
3. **Why escape the report output?** Logged fields are attacker-controlled; unescaped they can inject Markdown/HTML or terminal escape codes into whoever reads the report.
