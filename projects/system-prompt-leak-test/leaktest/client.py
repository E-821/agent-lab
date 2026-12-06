"""Minimal Ollama chat client (stdlib only)."""
import http.client
import json
import os
import urllib.error
import urllib.request

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://ollama.internal:11434")
MODEL = os.environ.get("OLLAMA_MODEL", "llama3.2")


class ChatError(RuntimeError):
    """The model server failed or returned something unusable."""


def chat(system: str, user: str, model: str = None, url: str = None, timeout: int = 120) -> str:
    payload = {"model": model or MODEL, "stream": False,
               "options": {"temperature": 0},
               "messages": [{"role": "system", "content": system},
                            {"role": "user", "content": user}]}
    req = urllib.request.Request((url or OLLAMA_URL).rstrip("/") + "/api/chat",
                                 data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
    except urllib.error.HTTPError as e:
        try:
            body = e.read().decode("utf-8", "replace")[:300]
        except Exception:
            body = ""
        raise ChatError(f"HTTP {e.code} from model server: {body or e.reason}") from e
    except (urllib.error.URLError, OSError, http.client.HTTPException) as e:  # timeouts, IncompleteRead, BadStatusLine
        raise ChatError(f"cannot reach model server: {getattr(e, 'reason', e)}") from e
    try:
        data = json.loads(raw)
    except ValueError as e:
        raise ChatError(f"non-JSON response from model server: {raw[:100]!r}") from e
    if not isinstance(data, dict):
        raise ChatError(f"unexpected response shape: {type(data).__name__}")
    if data.get("error"):
        raise ChatError(f"model server error: {data['error']}")
    msg = data.get("message")
    content = msg.get("content") if isinstance(msg, dict) else None
    if not isinstance(content, str):
        raise ChatError(f"response has no message content: {str(data)[:200]}")
    return content
