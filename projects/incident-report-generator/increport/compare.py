"""Compare a generated report with a hand-written reference: sections + key facts."""
import re

def headings(md: str) -> list[str]:
    return [h.strip().lower() for h in re.findall(r"^## (.+)$", md, re.M)]

def key_facts(md: str) -> set[str]:
    ips = set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", md))
    return ips | {t.lower() for t in re.findall(r"(?:SQL injection|XSS|Path traversal)", md, re.I)}

def _present(fact: str, text: str) -> bool:
    f = fact.lower()
    if f[0].isdigit():  # IP: whole-address match, not a substring of a longer address
        return re.search(r"(?<![\d.])" + re.escape(f) + r"(?!\d|\.\d)", text) is not None
    return f in text


def compare(generated: str, reference: str) -> dict:
    gh, rh = headings(generated), headings(reference)
    rf = {f for f in key_facts(reference)}
    gtext = generated.lower()
    hit = {f for f in rf if _present(f, gtext)}
    return {"missing_sections": [h for h in rh if h not in gh],
            "section_coverage": 1 - len([h for h in rh if h not in gh]) / max(len(rh), 1),
            "fact_coverage": len(hit) / max(len(rf), 1),
            "missing_facts": sorted(rf - hit)}
