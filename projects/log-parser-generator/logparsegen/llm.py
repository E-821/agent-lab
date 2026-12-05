"""Minimal Ollama client (stdlib only). Tests mock `chat`."""
import json, os, urllib.request

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://ollama.internal:11434")
MODEL = os.environ.get("OLLAMA_MODEL", "llama3")


def chat(prompt: str, url: str = None, model: str = None, timeout: int = 120) -> str:
    body = json.dumps({"model": model or MODEL, "prompt": prompt, "stream": False,
                       "options": {"temperature": 0}}).encode()
    req = urllib.request.Request((url or OLLAMA_URL).rstrip("/") + "/api/generate",
                                 data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)["response"]
