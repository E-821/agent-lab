# DNS Tunneling Detector

Offline detector that reads a CSV of DNS queries and flags names that look like DNS tunneling (data smuggled in subdomain labels), using three features: **Shannon entropy** of the subdomain part, **total query length**, and **subdomain label count**. Log files only; no live capture.

## Why it matters
DNS is rarely blocked, so malware and exfiltration tools encode data into labels (`<base32>.t.evil.test`). Those names are long, random-looking and label-heavy, which makes them detectable from resolver logs.

## Architecture
```mermaid
flowchart LR
  G[generate.py synthetic CSV] --> C[(queries.csv)]
  C --> D[detector.py: split name, entropy, length, labels]
  D --> J[flagged JSON]
  D --> S[summary table]
```

## Usage
```
make test            # offline tests
make run             # generate sample.csv, detect, write flagged.json
python3 -m dnstunnel.detector logs.csv --entropy 3.8 --length 70 --subdomains 5
```
CSV needs a `qname` column (a UTF-8 BOM and header case are tolerated; a missing column is an error, exit 2); `timestamp`, `client`, `qtype` are passed through. Defaults: entropy > 3.5 bits/char (only on subdomain text of >=16 chars), length > 60, subdomains > 4 (`--min-entropy-len` adjusts the 16-char floor). The registered-domain label (e.g. `example` in `a.b.example.com`) has its own, stricter test (entropy > 4.0 on labels of >=24 chars; `--domain-entropy`, `--domain-min-len`), whatever the label count, so `<payload>.com` and `x.<payload>.com` are both caught while long ordinary names like `cloudflareinsights.com` are not. Hits from a random-looking domain are grouped per TLD (`top: *.com`), so one tunnel using throwaway domains shows up as one line. Malformed CSVs, duplicate column names and an unwritable `--out` exit 2 with an `error:` message. The flag rate counts only non-blank queries.

## Example output (from `make run`, 200 benign + 20 synthetic tunnel queries)
```
metric                value
------------------------------
queries               220
flagged               20
flag rate             9.1%
top: evil-example.test  20
```
First flagged record:
```json
{"timestamp": "1700000002", "client": "10.0.0.99",
 "qname": "hsly476bajq6acqppscwswerjntixh4a4rlln66xhzvmi2erg4.gdybuxiutl7h67w2sqa.t.evil-example.test",
 "qtype": "TXT",
 "metrics": {"entropy": 4.631, "domain_entropy": 3.022, "length": 90, "subdomains": 3},
 "reasons": ["high_entropy", "long_query"]}
```

## Limitations
- The synthetic set is easy; perfect scores there say nothing about real traffic. CDNs, DKIM/DNSBL lookups and hashed hostnames produce false positives; tune thresholds on your own logs.
- Base-domain extraction takes the last two labels (no public-suffix list), so `a.b.co.uk` is mis-split.
- Per-query only: no rate, TXT/NULL volume or per-client aggregation. Low-and-slow tunnels with short labels evade it.
