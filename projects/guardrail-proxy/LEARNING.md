# Learning notes

## How it works
Every request is rewritten: regexes in `guardrail/rules.py` match injection phrases ("ignore previous instructions", fake `<|system|>` tags…) and replace them with `[removed]`. Each space in a pattern matches any run of whitespace, so a newline or double space between words can't dodge a rule. Every text field the model reads is checked (`system`, list-style content, even client-sent `assistant` turns), because an attacker can put an injection in any of them. The upstream reply is then scanned for PII and matches are replaced with `[REDACTED:TYPE]`. The whole JSON response is walked, not just one field, so OpenAI-style `choices[]` and tool-call arguments are covered too. Card numbers must pass the Luhn check to cut false positives, and every group-aligned window of a digit run is tested, so digits sitting next to a card can't hide it.

## Key concept
Defence in depth for LLM apps: treat both model input and output as untrusted. Pattern filters are bypassable (obfuscation, other languages), so they complement, not replace, least-privilege tooling and output handling.

## Interview questions
1. **Why filter output as well as input?** Models can leak PII from context or training data regardless of the prompt; output is the last control point.
2. **How can this filter be bypassed?** Leetspeak, encoding (base64), translation, splitting across turns. Mitigate with classifiers, normalisation and privilege separation.
3. **Why Luhn-check card numbers?** It rejects random 16-digit strings, reducing false positives that would corrupt legitimate answers.
