# Sigma rule test harness

A small CLI that loads Sigma YAML rules, compiles them into a simplified rule object and runs them against sample JSON logs (Windows events, syslog, Docker). It reports which rules fire, previews matched events, and **flags rules that never fire**.

## Why it matters
Detection rules rot silently: a typo in a field name yields a rule that never alerts. Running every rule against known-good and known-bad samples is the cheapest regression test for a detection pipeline.

## Architecture
```mermaid
flowchart LR
  Y[rules/*.yml] --> P[rule.py: parse + condition AST]
  L[logs/*.json, *.jsonl] --> E[engine.py: match]
  P --> E --> C[cli.py] --> O[console preview / JSON / CSV]
```

## Supported Sigma subset
- Selections as maps (AND) or lists of maps (OR); keyword lists
- Modifiers: `contains`, `startswith`, `endswith`, `re`, `all`; `*`/`?` wildcards in equals
- Conditions: `and`, `or`, `not`, parentheses, `1 of sel_*`, `all of them`
- Case-insensitive field names and values, dotted paths for nested fields (flat keys like `"a.b"` also work)
- List-valued event fields match if any element matches; keyword lists search event values only (not key names)
- Empty selections are rejected at load time; malformed log files/lines are reported as errors (exit code 1) without aborting the run
- Not supported: `near`/aggregation (`count`, `timeframe`), field mappings/pipelines, `base64`, `cidr`. Unsupported modifiers raise a load error instead of silently never matching.

## Usage
```
pip install -r requirements.txt   # PyYAML (+ pytest)
make test
make run
python3 -m sigmatest.cli rules logs --json out.json --csv out.csv --fail-on-silent
```
Exit code is 1 on load errors, or with `--fail-on-silent` when a rule never fires (usable in CI).

## Example output (`make run`)
```
8 rules, 12 events, 0 load errors

[FIRES ] Encoded hidden PowerShell (high) - 1 match(es)
    windows.json:3: {"EventID": 4104, "Channel": "PowerShell", "ScriptBlockText": "powershell -enc SQBFAFgA... -nop -w hidden"}
[FIRES ] Windows failed logon (low) - 1 match(es)
    windows.json:2: {"EventID": 4625, "Channel": "Security", "TargetUserName": "admin", "IpAddress": "10.0.0.50", "LogonType": 3}
[SILENT] Mimikatz keyword (never fires on samples) (critical) - 0 match(es)
[FIRES ] Office app spawning command shell (high) - 1 match(es)
    windows.json:0: {"EventID": 4688, "Channel": "Security", "NewProcessName": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "c
[FIRES ] Privileged container (medium) - 1 match(es)
    docker.json:3: {"container": "app", "stream": "stdout", "log": "started in privileged mode", "HostConfig": {"Privileged": true
[FIRES ] Read of /etc/shadow (high) - 1 match(es)
    syslog.jsonl:2: {"program": "sudo", "message": "alice : TTY=pts/0 ; COMMAND=/bin/cat /etc/shadow", "host": "web01"}
[FIRES ] SQL injection pattern in container log (high) - 1 match(es)
    docker.json:0: {"container": "juice-shop", "stream": "stdout", "log": "GET /rest/products/search?q=' OR 1=1-- 200"}
[FIRES ] SSH failed login for root (medium) - 1 match(es)
    syslog.jsonl:0: {"program": "sshd", "message": "Failed password for root from 203.0.113.9 port 4022 ssh2", "host": "web01"}

Never fired: Mimikatz keyword (never fires on samples)
```
The deliberately silent rule (`never_fires.yml`) demonstrates the flagging. `tests/fixtures/broken.yml` shows a load error.
