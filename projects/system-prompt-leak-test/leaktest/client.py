"""Minimal Ollama chat client (stdlib only)."""
import json
import os
import urllib.request

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://ollama.internal:11434")
MODEL = os.environ.get("OLLAMA_MODEL", "llama3.2")

def chat(system: str, user: str, model: str = None, url: str = None, timeout: int = 120) -> str:
    payload = {"model": model or MODEL, "stream": False,
               "options": {"temperature": 0},
               "messages": [{"role": "system", "content": system},
                            {"role": "user", "content": user}]}
    req = urllib.request.Request((url or OLLAMA_URL).rstrip("/") + "/api/chat",
                                 data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)["message"]["content"]
