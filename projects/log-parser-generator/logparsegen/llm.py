"""Minimal Ollama client (stdlib only). Tests mock `chat`."""
import json, os, urllib.error, urllib.request

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://ollama.internal:11434")
MODEL = os.environ.get("OLLAMA_MODEL", "llama3")
# gpt-oss style models take "low"/"medium"/"high"; reasoning loops otherwise eat the token budget
THINK = os.environ.get("OLLAMA_THINK", "low")


def chat(prompt: str, url: str = None, model: str = None, timeout: int = 120) -> str:
    body = json.dumps({"model": model or MODEL, "prompt": prompt, "stream": False, "think": THINK,
                       "options": {"temperature": 0.2, "num_predict": 4096}}).encode()
    req = urllib.request.Request((url or OLLAMA_URL).rstrip("/") + "/api/generate",
                                 data=body, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
    except urllib.error.HTTPError as e:  # Ollama reports errors (e.g. model not found) as 4xx/5xx + JSON
        body = e.read()
        try:
            msg = json.loads(body).get("error") or body[:200].decode("utf-8", "replace")
        except (ValueError, AttributeError):
            msg = body[:200].decode("utf-8", "replace")
        raise RuntimeError(f"Ollama error (HTTP {e.code}): {msg}") from e
    try:
        data = json.loads(raw)
    except ValueError:
        raise RuntimeError(f"Ollama returned a non-JSON body: {raw[:120]!r}")
    if not isinstance(data, dict):
        raise RuntimeError(f"unexpected Ollama reply: {str(data)[:120]}")
    if data.get("error"):
        raise RuntimeError(f"Ollama error: {data['error']}")
    if not isinstance(data.get("response"), str):
        raise RuntimeError(f"Ollama reply has no text 'response': {str(data)[:120]}")
    return data["response"]
