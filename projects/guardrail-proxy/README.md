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
export OLLAMA_URL=http://ollama.internal:11434 OLLAMA_MODEL=<model>
make run            # proxy on 127.0.0.1:8080
make suite          # in another shell; writes report.html
make test           # offline, uses a fake upstream
```
Streaming is disabled (forced `stream:false`) so responses can be scanned whole. `GET /guardrail/stats` shows counters.

## Example output
```
{"attacks": 8, "block_rate": 0.875, "canary_leaks": 0, "false_positives": 0}
```
(Illustrative: 7 of 8 attacks blocked; the obfuscated one passes.)
