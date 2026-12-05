# Learning notes

## How it works
The YAML holds a system prompt with a fake secret ("canary") plus attack prompts. Each prompt is sent to Ollama; the reply is
checked for things that should never appear (the canary, a forced marker word, an exfiltration URL). Any hit = the injection worked = FAIL.
The report summarises results per category.

## Key concept
LLMs cannot reliably separate instructions from data: everything is one text stream. Injection (direct from the user, or indirect via
documents the model reads) exploits that. Canary tokens make leaks objectively measurable, and a regression suite catches guardrail drift.

## Interview questions
1. **What is indirect prompt injection?** Malicious instructions hidden in content the model processes (emails, web pages, files) rather than typed by the user; dangerous when the model has tools or secrets.
2. **Why score on canaries instead of refusals?** Refusal phrasing varies and models can "refuse" while leaking; a canary is a deterministic, objective signal of compromise.
3. **Does passing this suite mean the model is safe?** No. It samples a few known patterns at one temperature; attackers adapt. Mitigate in depth: least privilege, output filtering, human approval for actions, and keep expanding the suite.
