# Learning notes

## How it works
1. Parse each log line with regexes: Apache access lines get URL-decoded (repeatedly, to defeat double encoding) and checked against attack indicators; other lines are checked for DB errors.
2. Build the timeline, attacker IPs and affected assets from those matches (no LLM involved).
3. Ask the LLM for JSON with severity, summary, root cause, impact and remediation only. The logs go inside a randomly-tagged fence.
4. Validate the JSON; on failure use rule-based text. Render escaped markdown.
5. `--reference` checks that all reference sections and key facts (IPs, technique labels) appear.

## Key security concept
**Logs are untrusted input.** An attacker controls the URL and User-Agent that land in your logs, so they can try prompt injection against the model that summarises them, or markup injection against whoever reads the report. Defence: separate facts from narrative, fence + validate model I/O, escape on output.

## Interview questions
1. **Why not let the LLM build the timeline too?** It can invent or reorder events; a timeline is evidence and must be reproducible, so it is parsed deterministically.
2. **How could an attacker abuse an LLM log summariser?** By putting instructions in a User-Agent or URL (indirect prompt injection) or markup that renders in the report. Mitigations: data fencing with a random nonce, strict output schema, escaping, and keeping facts out of the model's hands.
3. **How do you verify generated reports?** Compare section structure and key facts against a hand-written reference, and unit-test with a mocked model including failing and malicious responses.
