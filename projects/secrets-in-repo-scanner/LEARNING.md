# Learning notes

## How it works
Each file is read line by line. A line is checked against regex rules (cheap keyword pre-filter first), then
long tokens are scored with Shannon entropy: random keys use more distinct characters evenly, so they score
higher than words. Placeholders (`changeme`, `${VAR}`) are dropped, and findings are redacted.

## Key concept
Secrets in source are exposed to everyone with repo access, forks, CI logs, and git history. Removing the line
is **not** enough: the secret must be **rotated**. Defence in depth = pattern rules (precise), entropy (broad, noisy),
and a pre-commit/CI gate.

## Interview questions
1. **Why combine regexes with entropy?** Regexes are precise for known formats but miss custom secrets; entropy catches unknown random strings but yields false positives. Together they balance precision and recall.
2. **A key was committed and then deleted. Are you safe?** No. It remains in history and clones. Rotate/revoke it first, then optionally rewrite history.
3. **How do you reduce false positives?** Keyword pre-filters, placeholder allowlists, charset-specific entropy thresholds, inline ignore markers, skipping vendor dirs (but always reporting what was skipped, since a silent skip is an attacker's bypass), and reviewing by severity.
