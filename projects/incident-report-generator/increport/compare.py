"""Compare a generated report with a hand-written reference: sections + key facts."""
import re

def headings(md: str) -> list[str]:
    return [h.strip().lower() for h in re.findall(r"^## (.+)$", md, re.M)]

def key_facts(md: str) -> set[str]:
    ips = set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", md))
    return ips | {t.lower() for t in re.findall(r"(?:SQL injection|XSS|Path traversal)", md, re.I)}

def compare(generated: str, reference: str) -> dict:
    gh, rh = headings(generated), headings(reference)
    rf = {f for f in key_facts(reference)}
    gtext = generated.lower()
    hit = {f for f in rf if f.lower().split(":")[0] in gtext}
    return {"missing_sections": [h for h in rh if h not in gh],
            "section_coverage": 1 - len([h for h in rh if h not in gh]) / max(len(rh), 1),
            "fact_coverage": len(hit) / max(len(rf), 1),
            "missing_facts": sorted(rf - hit)}
