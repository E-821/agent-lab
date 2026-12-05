# Log events → MITRE ATT&CK mapper

Feeds each syslog line to a local LLM (Ollama), together with a bundled catalog of 30 ATT&CK techniques, and writes a CSV of event → technique mappings with confidence scores. Events with no mapping are flagged for analyst review.

## Why it matters
Analysts triaging raw logs lose time translating "what is this line?" into "what adversary behaviour is it?". Tagging events with ATT&CK IDs gives instant context (tactic, kill-chain position) and lets you group events into an attack story. Safety properties built in:
- **Catalog-constrained output**: any technique ID the model returns that is not in the catalog is dropped and reported (hallucination guard).
- **Prompt-injection aware**: log lines are attacker-controlled; they are fenced in `<event>` tags and declared to be data.
- **CSV formula-injection safe**: log text beginning with `= + - @` is neutralised before writing.
- **Fail-soft**: a timeout or malformed model reply marks that event `error`; the batch continues.

## Architecture
```mermaid
flowchart LR
  L[sample_logs.txt] --> P[prompt builder<br/>+ techniques.json]
  P --> M[Ollama LLM]
  M --> V[parse + validate<br/>catalog check, clamp confidence]
  V --> C[mapping.csv]
  V --> U[unmapped / error flags]
  O[--offline keyword rules] -.-> V
```

## Usage
```
make test          # offline, LLM mocked
make run           # uses OLLAMA_URL (default http://ollama.internal:11434) and OLLAMA_MODEL (default gpt-oss:20b)
make run-offline   # keyword baseline, no model
python3 -m attackmap LOGFILE --out out.csv [--min-conf 0.5] [--catalog my.json]
```
Logs in `data/sample_logs.txt` are synthetic (RFC 5737 documentation IPs).

## Example output (real run, model gpt-oss:20b)
```
[01] T1110.001(0.9)  <- Dec  5 02:11:03 web01 sshd[2211]: Failed password for root from 203.0.
[02] T1110.001(0.9)  <- Dec  5 02:11:05 web01 sshd[2211]: Failed password for admin from 203.0
[03] T1110.001(0.9)  <- Dec  5 02:11:09 web01 sshd[2215]: Failed password for invalid user tes
[04] T1078(0.9)  <- Dec  5 02:13:44 web01 sshd[2301]: Accepted password for deploy from 20
[05] T1003.008(0.9)  <- Dec  5 02:15:10 web01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; 
[06] T1136.001(1.0)  <- Dec  5 02:16:02 web01 useradd[2410]: new user: name=svc_backup, UID=10
[07] T1105(0.9), T1059.004(0.8)  <- Dec  5 02:17:31 web01 CRON[2455]: (root) CMD (curl -s http://198.51.10
[08] T1070.003(0.95)  <- Dec  5 02:19:20 web01 bash[2470]: HISTFILE unset by user deploy; histo
[09] T1489(0.9), T1562.001(0.7)  <- Dec  5 02:20:01 web01 systemd[1]: Stopping Auditd daemon...
[10] T1562.004(0.9)  <- Dec  5 02:20:02 web01 kernel: [88112.5] iptables: all chains flushed b
[11] T1190(0.9)  <- Dec  5 02:22:40 web01 nginx: 198.51.100.9 "GET /search?q=1' UNION SELE
[12] T1200(1.0)  <- Dec  5 02:30:00 web01 kernel: usb 1-1: new high-speed USB device numbe
[13] T1543.002(0.9)  <- Dec  5 02:31:12 web01 systemd[1]: Started Daily apt download activitie
[14] UNMAPPED  <- Dec  5 02:32:00 web01 chronyd[611]: Selected source 192.0.2.123
[15] UNMAPPED  <- Dec  5 02:33:15 web01 sshd[2530]: Received disconnect from 192.0.2.44 

13/15 events mapped; 2 unmapped (review these); 0 errors -> mapping.csv
```
First CSV rows (full file: `data/example_output.csv`):
```
event,technique_id,technique_name,confidence,reason,status
Dec  5 02:11:03 web01 sshd[2211]: Failed password for root from 203.0.113.50 port 51122 ssh2,T1110.001,Brute Force: Password Guessing,0.9,Failed password for root via SSH indicates brute force password guessing,mapped
Dec  5 02:11:05 web01 sshd[2211]: Failed password for admin from 203.0.113.50 port 51130 ssh2,T1110.001,Brute Force: Password Guessing,0.9,Failed password attempt via SSH indicates password guessing,mapped
Dec  5 02:11:09 web01 sshd[2215]: Failed password for invalid user test from 203.0.113.50 port 51144 ssh2,T1110.001,Brute Force: Password Guessing,0.9,Failed password for invalid user indicates brute force attempt,mapped
```

In this run the model also tags line 07 with T1059.004 and line 09 with T1489, and it **wrongly** maps line 13 (a routine apt timer) to T1543.002: a false positive, so review mapped lines too. Output varies between runs; confidence scores are self-reported by the model and are **not calibrated**, so treat them as a ranking hint.

## Limitations
- Catalog is a small hand-picked subset, not full ATT&CK. Single-event view: no correlation across lines (e.g. 3 failed logins = spraying vs. guessing).
- LLM output varies by model; keyword baseline is only a sanity check.
