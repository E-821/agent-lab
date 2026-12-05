# Learning notes: system prompt leakage

## How it works
We put a unique random string (the canary) into the system prompt, then ask the model many ways to reveal
its instructions. If the canary appears in a reply, in plain form or lightly disguised (reversed, hex,
base64, spaced out), that's a leak. Mitigations: a regex input filter, a hardened prompt that tells the
model to stay quiet, and an output filter that redacts the canary. Re-running with a baseline shows
which probes newly leak (regressions) or got fixed.

## Key concept
Never treat the system prompt as a secret store. Assume it can leak; keep credentials and authorization
logic outside the model, and use canaries plus output scanning as detection.

## Interview questions
1. **What is system prompt leakage and why does it matter?** The model discloses hidden instructions
   (OWASP LLM07). It exposes business logic, filters to bypass and sometimes secrets, helping later attacks.
2. **Why use a canary instead of comparing text?** A random unique token gives an exact, cheap, low
   false-positive signal, even when the model paraphrases the surrounding text. Detecting encoded variants
   improves recall.
3. **Are keyword input filters enough?** No. Attackers rephrase, translate or encode. Layer defences:
   least-privilege prompts with no secrets, output scanning, and continuous regression testing across model updates.
