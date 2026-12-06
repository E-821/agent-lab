# Learning notes — WAF rules

## How it works
A WAF inspects each HTTP request and matches patterns in the parameters. Instead of "one match = block", this rule set uses
**anomaly scoring**: every rule that matches adds points, and one final rule blocks when the total reaches a threshold.
Before matching, values go through **transforms** (URL-decode, lowercase, strip `/**/` comments, collapse whitespace), so
`UNION/**/SELECT` and `%27%20OR` normalise to the same thing as the plain form. `evaluate.py` replays attacks and benign
requests, then reports detection rate and false-positive rate.

## Key concept
Detection vs. false positives is a trade-off, and WAFs are a *compensating control*: regexes can always be bypassed
(see the evasion list), so the real fix is parameterised queries, output encoding and avoiding shell calls.

## Interview questions
1. **Why anomaly scoring instead of block-on-first-match?** It lets weak signals combine, lets you tune one threshold
   instead of editing rules, and reduces false positives from single noisy patterns (this is how OWASP CRS works).
2. **Why normalise input before matching?** Attackers encode (double URL-encoding, comments, case changes); the WAF must
   decode the same way the backend will, or the payload slips through.
3. **How do you tell whether a WAF rule set is good?** Measure true-positive *and* false-positive rates on realistic
   traffic, test held-out and evasion payloads, run in detection-only mode first, and don't treat it as a substitute for fixing the app.
