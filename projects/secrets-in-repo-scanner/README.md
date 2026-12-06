# Secrets hygiene scanner

Pure-Python (stdlib only) scanner that walks a local repo and reports suspected hard-coded secrets
with file/line locations. Three detection layers:

1. **Built-in patterns**: AWS keys, GitHub/Slack/Google/Stripe tokens, private keys, certificates, JWTs, URL credentials, `password = "..."` assignments.
2. **Shannon-entropy** check for long random-looking strings no pattern knows about.
3. **Gitleaks cross-check**: `--gitleaks-toml gitleaks.toml` loads the `[[rules]]` of an upstream Gitleaks config (offline, from a file you supply) and reports extra hits; overlaps with built-in hits are de-duplicated.

## Why it matters
Leaked credentials in git history are a top breach cause. Catching them locally, before push, is cheap hardening. Output is **redacted** (first 4 chars + length) so the report itself is not a leak.

## Architecture
```mermaid
flowchart LR
  A[repo dir] --> B[file walker: skip .git, binaries, big files]
  B --> C[line scanner]
  R[built-in rules] --> C
  G[gitleaks.toml rules] --> C
  E[entropy detector] --> C
  C --> F[placeholder / ignore filter] --> O[redacted report, exit 1 if hits]
```

## Usage
```
make test
make run                                   # builds a synthetic demo repo and scans it
python3 -m secretscan.cli PATH [--gitleaks-toml F] [--no-entropy] [--json] [--min-severity high]
```
Suppress a line with `secretscan:ignore`. Exit code is 1 when findings exist (CI/pre-commit friendly).

## Example output (`make run`, synthetic secrets built at runtime)
```
[CRITICAL] app/config.py:1  aws-access-key-id (builtin)  AKIA…[20 chars]
[CRITICAL] deploy.env:1  github-pat (builtin)  ghp_…[40 chars]
[CRITICAL] key.pem:1  private-key (builtin)  ----…[31 chars]
[HIGH    ] app/config.py:2  url-credentials (builtin)  hunt…[11 chars]
[MEDIUM  ] app/config.py:4  high-entropy (entropy)  k8Jd…[32 chars]

5 suspected secret(s). Values are redacted; rotate anything real.
```

## Limitations
Scans the working tree only, not git history (use Gitleaks for that). Gitleaks rules using Go-only regex syntax are skipped. Entropy heuristics produce false positives (hashes, IDs); tune with `--min-severity`.
