# log-parser-generator

Give it a log file; it asks an LLM (your Ollama server) for a Python regex with named groups
based on the first N lines, **repairs it using failing examples**, then scores the final regex on the
remaining held-out lines: matches, coverage, fields, slow lines and the lines that fail.

## Why it matters for security
Detection starts with parsing. New log formats (appliances, custom apps) are blind spots until someone
writes a parser. An LLM can draft one quickly, but LLM output is untrusted: it can overfit the samples
or emit a catastrophic-backtracking (ReDoS) pattern that would hang your ingestion pipeline.
This tool treats the regex as untrusted code: it rejects invalid/empty/unbounded-nested-quantifier patterns,
patterns with no named groups and patterns that match arbitrary text (`.*`), runs every match in a
child process killed after a per-line timeout (2s), caps line length (over-long lines are reported
as `skipped`), counts slow matches and always validates against lines the model never saw.

## Architecture
```mermaid
flowchart LR
  L[log file] --> S[split: train N / held-out]
  S -->|samples| G[generator + prompt]
  G <--> O[(Ollama)]
  G --> C{check_safe + fullmatch on train}
  C -- failures fed back, max rounds --> G
  C --> E[evaluate on held-out]
  E --> R[coverage, fields, failing lines]
```

## Usage
```
pip install -r requirements.txt
make test
OLLAMA_URL=http://ollama.internal:11434 OLLAMA_MODEL=<model> python3 -m logparsegen samples/sshd.log --train 4
python3 -m logparsegen samples/sshd.log --train 4 --offline   # token heuristic baseline, no LLM
```
Flags: `--train N`, `--rounds R`, `--json`, `--offline`. Exit code 0 if coverage >= 95%, else 1.
`OLLAMA_THINK` (default `low`) controls reasoning effort for gpt-oss-style models.

## Example output (real runs on `samples/sshd.log`, 4 training lines, 6 held-out)
LLM (`gpt-oss 20b`):
```
pattern : (?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<service>\S+)\[(?P<pid>\d+)\]:\s+(?P<action>\w+)\s+password\s+for\s+(?:invalid\s+user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+port\s+(?P<port>\d+)\s+ssh2
rounds  : 2
fields  : timestamp, host, service, pid, action, user, ip, port
held-out: 2/6 matched (33%), slow=0, timeouts=0, skipped(too long)=0
  FAIL: Dec  1 10:02:15 web01 sshd[820]: Accepted publickey for carol from 192.168.1.21 port 5530 ssh2
  FAIL: Dec  1 10:03:30 web01 sshd[826]: Accepted publickey for erin from 192.168.1.22 port 5540 ssh2
  FAIL: Dec  1 10:04:00 web01 sshd[830]: Connection closed by 10.0.0.5 port 4022 [preauth]
  FAIL: Dec  1 10:04:10 web01 sshd[831]: Received disconnect from 10.0.0.5 port 4023:11: Bye Bye
```
Heuristic baseline (`--offline`):
```
pattern : Dec  (?P<num2>\d+) (?P<f3>\S+) (?P<f4>\S+) (?P<f5>\S+) (?P<f6>\S+) password for (?P<f9>\S+) (?P<f10>\S+) (?P<f11>\S+) (?P<f12>\S+) (?P<f13>\S+) (?P<f14>\S+)(?: (?P<rest>.*))?
rounds  : 0
fields  : num2, f3, f4, f5, f6, f9, f10, f11, f12, f13, f14, rest
held-out: 2/6 matched (33%), slow=0, timeouts=0, skipped(too long)=0
  FAIL: Dec  1 10:02:15 web01 sshd[820]: Accepted publickey for carol from 192.168.1.21 port 5530 ssh2
  FAIL: Dec  1 10:03:30 web01 sshd[826]: Accepted publickey for erin from 192.168.1.22 port 5540 ssh2
  FAIL: Dec  1 10:04:00 web01 sshd[830]: Connection closed by 10.0.0.5 port 4022 [preauth]
  FAIL: Dec  1 10:04:10 web01 sshd[831]: Received disconnect from 10.0.0.5 port 4023:11: Bye Bye
```
**Reading the result honestly:** the first 4 sample lines were all `Failed password` events, so the
LLM's regex is correct for that shape but fails the other message types in the held-out set
(2/6, 33%; exit code 1). That is the point of the held-out check: it exposes overfitting that a
train-only score (100%) would hide. Fix by choosing diverse samples (e.g. `--train 8`) or
passing a sample set covering each message type.

## Limitations
- One regex per format; multi-message-type logs (like sshd) usually need one pattern per type.
- The static ReDoS check is only a heuristic (e.g. `(?:a|a)+$` passes it). The real protection is
  the per-line timeout in a killable child process: a pathological line is counted as a timeout +
  failure instead of hanging the tool. Patterns you deploy elsewhere still need your engine's
  timeout or a linear-time engine (RE2).
- The match-all check is a probe heuristic; a pattern that is merely very loose can still score
  high coverage. Read the pattern and the `fields` list, not just the coverage number.
- Quality depends on the model; output is non-deterministic.
- Log lines are sent to the configured Ollama server: use only your own/synthetic data.

**Safety checks on the generated regex:** the parsed pattern is rejected if an unbounded repeat contains another unbounded repeat or an alternation (ReDoS), if it matches most junk probe strings (catch-alls like `.+`), or if a probe match is slow; all matching (probes included) runs in a child process with a per-line timeout, and after 3 timeouts the remaining lines count as failures. CRLF logs are supported; Ollama error messages (e.g. model not found) are shown as-is.
