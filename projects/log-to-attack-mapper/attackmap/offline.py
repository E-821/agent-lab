"""Tiny keyword baseline so the tool (and demos) work without a model."""
import json, re

RULES = [
    (r"Failed password|authentication failure", "T1110.001", 0.6),
    (r"Accepted (password|publickey)", "T1078", 0.3),
    (r"COMMAND=.*(/etc/shadow)", "T1003.008", 0.7),
    (r"\bsudo\b", "T1548.003", 0.4),
    (r"useradd|new user", "T1136.001", 0.7),
    (r"curl .*\|\s*bash|wget ", "T1105", 0.7),
    (r"HISTFILE unset|history -c", "T1070.003", 0.8),
    (r"Stopping Auditd|systemctl stop auditd", "T1562.001", 0.7),
    (r"iptables.*flushed", "T1562.004", 0.8),
    (r"UNION SELECT|' OR 1=1", "T1190", 0.7),
    (r"new .*USB device", "T1200", 0.4),
]


def offline_llm(prompt: str) -> str:
    m = re.search(r"<(event-[0-9a-f]+)>\n(.*?)\n</\1>", prompt, re.S)
    event = m.group(2)
    ms = [{"id": i, "confidence": c, "reason": "keyword rule"} for p, i, c in RULES if re.search(p, event)]
    return json.dumps({"mappings": ms})
