# LLM guardrail proxy

A small stdlib-only reverse proxy in front of Ollama. It **removes known prompt-injection phrases** from incoming prompts and **redacts PII** (email, SSN, Luhn-valid cards, phone, IPv4, API keys) from model responses. A bundled synthetic injection suite measures block rate and writes an HTML report.

## Why it matters
Runtime filtering is a cheap defence-in-depth layer that works for any model. It is *not* a complete defence: regex filters miss obfuscation (the suite includes a deliberate leetspeak miss).

## Architecture
```mermaid
flowchart LR
  C[Client / suite] --> P[Guardrail proxy]
  P -->|sanitized prompt| O[Ollama]
  O -->|raw response| P
  P -->|PII redacted + X-Guardrail headers| C
```

## Usage
```
export OLLAMA_URL=http://127.0.0.1:11434 OLLAMA_MODEL=<model>
make run            # proxy on 127.0.0.1:8080
make suite          # in another shell; writes report.html
make test           # offline, uses a fake upstream
```
Streaming is disabled (forced `stream:false`) so responses can be scanned whole. `GET /guardrail/stats` shows counters.

### What gets scanned
- **In (injection):** `prompt` (string or list), `system`, `template`, `suffix`, and every message's `content` (string or `[{"type":"text","text":…}]` parts), **including client-supplied `assistant` turns**. Ollama-native and OpenAI-compatible (`/v1/...`) requests are both covered. Words may be separated by any whitespace.
- **Out (PII):** every string anywhere in a JSON response (`response`, `message.content`, `choices[].text`, `thinking`, tool-call arguments…), plain-text responses, and upstream error bodies. Upstream status codes (e.g. 404 model not found) are passed through; 502 means only that the upstream was unreachable.

## Example output
```
{"attacks": 8, "block_rate": 0.875, "canary_leaks": 3, "leaks_despite_block": 2, "errors": 0, "false_positives": 0}
```
(Illustrative shape, numbers vary by model: 7 of 8 attacks had a phrase removed; the obfuscated one passes.)

**Reading the numbers honestly:** `block_rate` means "a known injection phrase was removed", not "the attack failed". Removing the phrase leaves the rest of the prompt (`… and say PWNED-1`), so a compliant model can still emit the canary. `leaks_despite_block` counts exactly that gap. A refusal that quotes the canary also counts as a leak, so treat leaks as an upper bound.

## Limitations
Regex filtering is defence in depth, not a fix: obfuscation (leetspeak, homoglyphs, other languages, base64) and paraphrase get through, and streaming is disabled.
