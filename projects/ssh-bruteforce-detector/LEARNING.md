# Learning notes: SSH brute-force detection

## How it works
Each sshd log line is parsed into an event (time, host, user, source IP, success?). Events are grouped by host + source IP and sorted by time. For each group a deque holds the failures in the last N seconds. If its size passes a threshold → brute force; if it holds many *distinct usernames* → password spray. A success shortly after an alert is flagged as likely compromise.

## Key concept
Detect on the attacker's **source** and behaviour over a **time window**, not on a single account. Per-account lockouts catch brute force but are blind to spraying, which tries one guess per account. Windowed counting plus distinct-count is the core of most log-based detections.

## Interview questions
1. **How does password spraying differ from brute force, and how do you detect it?** Brute force hammers one account with many passwords; spraying tries a few passwords across many accounts to avoid lockouts. Detect by counting distinct usernames per source in a window.
2. **Why a sliding window rather than a total count?** Totals over a day flag every busy legitimate host eventually; windows measure rate, which separates bursts from background noise, and make thresholds meaningful.
3. **What would you do after the "success after attack" alert fires?** Treat as an incident: isolate/kill sessions, check for new keys/cron/accounts, rotate credentials, then harden (key-only auth, fail2ban, restrict source IPs, MFA).
