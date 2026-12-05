# C2 Beaconing Detector

Parses connection logs, computes inter-arrival times per (src, dst, port) flow, and flags
flows that check in at regular intervals — the classic signature of malware calling home to a C2 server.

## Why it matters
Implants often "sleep and poll" on a fixed timer with a little jitter. Payloads and domains change
easily; timing regularity is harder to hide, so it is a durable detection (MITRE ATT&CK T1071 / T1573 context).

## Architecture
```mermaid
flowchart LR
  L[conn log CSV] --> P[load_log] --> G[group by src,dst,port] --> I[inter-arrival times]
  I --> S[CV + MAD ratio] --> T{thresholds} --> J[candidates.json]
  T --> Tab[table] 
  T --> Pl[optional plot]
```

## Method
Rows with a missing field or a non-finite timestamp are skipped and counted as malformed.
For each flow with >= `--min-events` events (minimum effective value 2): `cv = std/mean` of intervals and
`mad_ratio = MAD/median` (robust to missed check-ins). Flag if median period >= 1 s and
`cv <= --max-cv` (0.25) or `mad_ratio <= --max-mad-ratio` (0.2). Score = 1 − (min(cv,1) + min(mad_ratio,1)) / 2, so a clean beacon outranks a flow that only passes the MAD test. Connections closer than `--min-period` (1 s) count as one check-in (implants often open several per check-in), and a flow needs at least 5 check-ins (`--min-events`, default 8) before it can be flagged. The CSV may have a UTF-8 BOM; a header missing `ts`/`src`/`dst`/`dport` is an error (exit 2); `bytes` may be a float; src/dst/dport are normalised (`0443`, `443.0` → `443`).

## Usage
Input CSV header: `ts,src,dst,dport[,bytes]` (`ts` epoch seconds or ISO-8601).
```
make test
make run     # generates synthetic sample.csv, analyses it, writes candidates.json and flows.png (if matplotlib is installed)
python3 -m beacon.cli my.csv --max-cv 0.2 --json-out out.json
```
Stdlib only; matplotlib is optional (plot only).

## Example output (synthetic data, real run)
```
SRC        DST           PORT     N   PERIOD     CV    MAD  SCORE  FLAG
-----------------------------------------------------------------------
10.0.0.5   203.0.113.9   443     60   59.587  0.059 0.0531  0.944  BEACON
10.0.0.8   198.51.100.4  8080    34     30.0 0.3264    0.0  0.837  BEACON
10.0.0.12  192.0.2.1     443     20  165.872 0.8252 0.8616    0.0  -
...
254 rows (0 malformed skipped), 12 flows analysed, 2 candidate beacon(s) -> candidates.json
```
Note host 10.0.0.8 (missed check-ins) has a high CV but is still caught thanks to the MAD test, ranked below the clean 60 s beacon.

## Limitations
- Only fixed-period beacons with modest jitter; high-jitter (>~50%) or randomized sleep evades it.
- Legit periodic traffic (NTP, update checks, monitoring) will be flagged — allowlist before alerting.
- Thresholds are untuned heuristics; tested only on synthetic data.
