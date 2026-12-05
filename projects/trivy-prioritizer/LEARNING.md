# Learning notes: vulnerability prioritization

## How it works
Trivy lists known CVEs in an image's packages. The tool reads that JSON, looks each CVE up in a local EPSS table (probability it will be exploited in the next 30 days), combines it with severity and CVSS into a 0–100 score, sorts, and attaches a fix hint based on whether a fixed version exists and whether the package is OS-level (rebuild/upgrade base) or language-level (bump dependency).

## Key concept
Risk = likelihood × impact. CVSS measures impact/severity only; EPSS measures likelihood. (CISA's KEV list — confirmed exploited — is a stronger signal still and a natural next feature.)

## Interview questions
1. **Why not just sort by CVSS?** CVSS says how bad a flaw could be, not whether anyone exploits it. Most high-CVSS CVEs are never exploited; EPSS focuses effort on the few that are.
2. **What does a CVE missing from EPSS mean?** Unknown, not safe — new CVEs may not be scored yet. The tool flags it `n/a` and falls back to severity/CVSS instead of treating it as zero risk.
3. **How would you use this in CI?** Run Trivy, then `--fail-above N` to fail the build on high-priority findings only, with the EPSS snapshot refreshed daily, rather than blocking on every CRITICAL.
