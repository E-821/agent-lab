# Learning notes

## How it works
Each query name is split into subdomain labels and a base domain. Encoded payloads make the subdomain text long and nearly random, so we compute Shannon entropy (average bits per character), total length, and label count, and flag anything above a threshold. Entropy is skipped for short strings because it is noisy there. The registered-domain label gets its own stricter test (longer and more random than real brand names), applied whatever the number of labels, so a payload used as a throwaway domain (`<payload>.com` or `x.<payload>.com`) is caught without flagging ordinary long names like `cloudflareinsights.com`.

## Key concept
Detecting covert channels via statistical features of protocol fields. Attackers must fit data into labels (<=63 chars each, 253 total), which leaves measurable fingerprints.

## Interview questions
1. **Why is entropy useful here, and when does it fail?** Encoded data has near-uniform character distribution (high entropy) versus dictionary-like hostnames. It fails on short strings and on legit random names (CDNs, hashes, DKIM); mitigate with minimum length, allowlists and combining features.
2. **How could an attacker evade it?** Use short labels, dictionary-word encoding, or low query rates. Defenses: per-client volume/rate baselines, record-type analysis (TXT/NULL), and newly-seen-domain checks.
3. **Why generate synthetic data, and what is the risk?** It makes tests deterministic and safe, but it can overfit to easy cases; validate against real labeled logs before trusting thresholds.
