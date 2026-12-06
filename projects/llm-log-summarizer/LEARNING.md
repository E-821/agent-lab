# Learning notes

## How it works
Each log line is parsed into time/host/process/message. Batches go to a local model with a strict prompt asking
for JSON `{id, severity, evidence}`. We never trust the reply: we check the JSON shape, that severity is one of
the five levels, and that the evidence really appears in the original line. Anything missing or invalid is
classified by simple regex rules instead, and rules can veto a model that under-rates something obviously bad.

## Key security concept
**Treat LLM output and LLM input as untrusted.** Logs are attacker-influenced (usernames, URLs, user-agents),
so they can carry prompt injection; model output can be wrong or invented. Defense: separate data from
instructions, validate outputs against ground truth, and keep deterministic guardrails (defense in depth).

## Interview questions
1. **How could an attacker abuse an LLM-based log triage tool?**
   By planting instructions in log fields (e.g. a username) to downgrade severity or hide events. Mitigate with
   data fencing, output validation, and a rule-based severity floor the model can't override.
2. **Why verify the evidence line against the source?**
   Models hallucinate; an analyst acting on invented evidence wastes time or misses the real issue. A substring check against the event message makes evidence auditable; a minimum length stops the model passing with a single character.
3. **Why run the model locally?**
   Logs hold sensitive hostnames, IPs and usernames; local inference avoids sending them to third parties, and works offline.
