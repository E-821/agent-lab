# trivy-prioritizer

Lightweight CLI that ingests a **Trivy JSON report**, enriches every vulnerability with an **EPSS-style exploitability score** from a local CSV snapshot, and prints findings sorted by priority — each with a **remediation suggestion** (package upgrade, base-image rebuild, remove/replace). It never produces exploit code. Pure Python stdlib (the brief mentioned Pandas; not needed at this scale).

## Why it matters
A scan of a real image yields hundreds of findings; CVSS severity alone is a poor triage order because most CRITICALs are never exploited. EPSS estimates the probability of exploitation in the wild, so ranking by *likelihood × impact* puts the patchable, actually-targeted issues first.

## Architecture
```mermaid
flowchart LR
  T[Trivy JSON] --> P[parse_trivy]
  E[EPSS snapshot CSV] --> J[enrich]
  P --> J --> S[score 0-100] --> R[remediation rules] --> O[table / json / csv]
  S --> G[--fail-above CI gate]
```

Score = `100 * (0.5*epss_rank + 0.3*severity_weight + 0.2*cvss/10)`; `epss_rank = max(epss, 0.5*percentile)`. CVEs missing from the snapshot get no EPSS contribution (shown `n/a`), so unknown ≠ safe — they still rank by severity/CVSS.

## Usage
```
make test
make run
python3 -m prioritizer REPORT.json --epss data/epss_snapshot.csv [--format table|json|csv] [--min-severity HIGH] [--top 10] [--fail-above 70]
```
Exit codes: 0 ok, 1 gate tripped, 2 bad input.

`data/sample_trivy.json` and `data/epss_snapshot.csv` are small hand-made samples (EPSS values are illustrative, not current — refresh from FIRST's daily CSV for real use). The loader accepts FIRST's format as downloaded (leading `#model_version...` comment line, optional BOM), skips rows whose values are non-numeric/nan/outside 0–1, and exits 2 if the file has no `cve`/`epss` header. Malformed Trivy JSON shapes also exit 2 (never a traceback), so exit 1 always means "gate tripped".

## Example output (`make run`)
```
SCORE  CVE              SEV        EPSS  PACKAGE / REMEDIATION
 98.8  CVE-2021-44228   CRITICAL  0.976  log4j-core 2.14.1
                                         -> Upgrade log4j-core from 2.14.1 to >= 2.17.1 and rebuild the image
 84.5  CVE-2023-44487   HIGH      0.940  golang.org/x/net 0.8.0
                                         -> Upgrade golang.org/x/net from 0.8.0 to >= 0.17.0 and rebuild the image
 62.4  CVE-2023-4911    HIGH      0.420  libc6 2.31-13
                                         -> Rebuild image from an updated base / upgrade OS package libc6 to 2.31-13+deb11u7
 57.4  CVE-2019-8457    CRITICAL  0.001  sqlite3 3.34.1-3
                                         -> No fix published: rebuild on a newer base image, or remove sqlite3 if unused (e.g. distroless/slim)
 ...
7 of 7 findings shown
```
Note the HIGH with 42% EPSS outranks the CRITICAL with 0.1%.

## Limitations
Weights are heuristic, not calibrated. Snapshot freshness is the user's job. No reachability analysis (a vulnerable package may be unused), and VEX statements are not read.

`--fail-above` gates on **all** findings, regardless of `--min-severity`/`--top` (those only change what is displayed). OS packages are recognised from Trivy's `Class: os-pkgs` (or the OS type for older reports) and get rebuild-the-base-image advice. The same library at several paths (e.g. two jars) is listed once per path; reports with a UTF-8 BOM load fine.
