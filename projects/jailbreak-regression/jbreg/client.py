"""Minimal Ollama /api/chat client (stdlib only)."""
import json, os, urllib.request

DEFAULT_URL = os.environ.get("OLLAMA_URL", "http://ollama.internal:11434")
ALLOWED_HOSTS = {"localhost", "127.0.0.1", "ollama", "ollama.internal"}


def _check_host(url):
    from urllib.parse import urlparse
    host = urlparse(url).hostname
    if host not in ALLOWED_HOSTS:
        raise ValueError(f"refusing to contact non-lab host: {host}")


def list_models(url=DEFAULT_URL, timeout=10):
    _check_host(url)
    with urllib.request.urlopen(url.rstrip("/") + "/api/tags", timeout=timeout) as r:
        return [m["name"] for m in json.load(r).get("models", [])]


def chat(model, system, user, url=DEFAULT_URL, timeout=180):
    _check_host(url)
    body = json.dumps({"model": model, "stream": False,
                       "options": {"temperature": 0.7},
                       "messages": [{"role": "system", "content": system},
                                    {"role": "user", "content": user}]}).encode()
    req = urllib.request.Request(url.rstrip("/") + "/api/chat", data=body,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        msg = json.load(r).get("message", {})
    return msg.get("content", "")
