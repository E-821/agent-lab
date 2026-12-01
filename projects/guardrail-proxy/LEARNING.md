# Learning notes

## How it works
Every request is rewritten: regexes in `guardrail/rules.py` match injection phrases ("ignore previous instructions", fake `<|system|>` tags…) and replace them with `[removed]`. The upstream reply is then scanned for PII and matches are replaced with `[REDACTED:TYPE]`. Card numbers must pass the Luhn check to cut false positives.

## Key concept
Defence in depth for LLM apps: treat both model input and output as untrusted. Pattern filters are bypassable (obfuscation, other languages), so they complement, not replace, least-privilege tooling and output handling.

## Interview questions
1. **Why filter output as well as input?** Models can leak PII from context or training data regardless of the prompt; output is the last control point.
2. **How can this filter be bypassed?** Leetspeak, encoding (base64), translation, splitting across turns. Mitigate with classifiers, normalisation and privilege separation.
3. **Why Luhn-check card numbers?** It rejects random 16-digit strings, reducing false positives that would corrupt legitimate answers.
