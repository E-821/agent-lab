"""Reverse proxy: sanitize prompts in, redact PII out. Non-streaming only
(stream is forced to false so responses can be scanned whole)."""
import json, os, sys, threading, urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from .scan import sanitize_prompt, redact_pii

UPSTREAM = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")
MAX_BODY = 1 << 20  # 1 MiB request cap
STATS = {"requests": 0, "sanitized": 0, "redacted": 0}
_STATS_LOCK = threading.Lock()  # handlers run in parallel threads


def bump(**inc):
    with _STATS_LOCK:
        for k, v in inc.items():
            STATS[k] += v


class BadRequest(ValueError):
    pass


def _sanitize_text_or_parts(value, hits):
    """Sanitize a string, a list of strings, or a list of content parts
    ({"type": "text", "text": ...}) as used by OpenAI-style APIs."""
    if isinstance(value, str):
        value, h = sanitize_prompt(value); hits += h
    elif isinstance(value, list):
        for i, part in enumerate(value):
            if isinstance(part, str):
                value[i], h = sanitize_prompt(part); hits += h
            elif isinstance(part, dict) and isinstance(part.get("text"), str):
                part["text"], h = sanitize_prompt(part["text"]); hits += h
    return value


def clean_request(body):
    """Sanitize every client-controlled text field the model will read.

    Covers Ollama (/api/generate: prompt, system, template; /api/chat: messages)
    and OpenAI-compatible (/v1/completions: prompt as str or list; /v1/chat/completions:
    messages with str or list content). Assistant turns are sanitized too: in a
    proxied request they come from the client, so they are not trusted history.
    """
    hits = []
    for key in ("prompt", "system", "template", "suffix"):
        if key in body:
            body[key] = _sanitize_text_or_parts(body[key], hits)
    msgs = body.get("messages")
    if msgs is not None:
        if not isinstance(msgs, list):
            raise BadRequest("messages must be a list")
        for m in msgs:
            if not isinstance(m, dict):
                raise BadRequest("each message must be an object")
            if "content" in m:
                m["content"] = _sanitize_text_or_parts(m["content"], hits)
    body["stream"] = False
    return body, hits


def redact_json(obj, counts):
    """Redact PII in every string anywhere in a JSON value (response, message.content,
    choices[].text, choices[].message.content, thinking, tool_call arguments, ...)."""
    if isinstance(obj, str):
        out, c = redact_pii(obj)
        for k, v in c.items():
            counts[k] = counts.get(k, 0) + v
        return out
    if isinstance(obj, list):
        return [redact_json(x, counts) for x in obj]
    if isinstance(obj, dict):
        return {k: redact_json(v, counts) for k, v in obj.items()}
    return obj


def clean_response(body):
    counts = {}
    return redact_json(body, counts), counts


def filter_upstream(ctype, raw):
    """Redact an upstream body of any type. Returns (bytes, content_type, counts).
    JSON is redacted field by field, text is redacted as text, binary passes through."""
    counts = {}
    try:
        obj = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        if ctype.startswith("text/") or not ctype:
            text, counts = redact_pii(raw.decode("utf-8", "replace"))
            return text.encode(), ctype or "text/plain; charset=utf-8", counts
        return raw, ctype, counts
    obj = redact_json(obj, counts)
    return json.dumps(obj).encode(), "application/json", counts


def fetch(req, timeout):
    """Call upstream. Returns (status, content_type, body); upstream 4xx/5xx are
    returned as-is rather than hidden behind a 502. Raises only on network errors."""
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.headers.get("Content-Type", ""), r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Content-Type", ""), e.read()


def make_handler(upstream):
    class H(BaseHTTPRequestHandler):
        def _send_bytes(self, code, data, ctype, headers=None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers(); self.wfile.write(data)

        def _send(self, code, obj, headers=None):
            self._send_bytes(code, json.dumps(obj).encode(), "application/json", headers)

        def _path_ok(self):
            # Must be an origin-form path; otherwise "@host" or "//host" style
            # request targets could redirect the upstream URL (SSRF).
            if self.path.startswith("/") and not self.path.startswith("//"):
                return True
            self._send(400, {"error": "bad path"})
            return False

        def _relay(self, req, timeout, headers=None):
            try:
                status, ctype, raw = fetch(req, timeout)
            except Exception as e:  # network error / timeout: upstream unreachable
                return self._send(502, {"error": f"upstream unreachable: {e}"})
            data, ctype, pii = filter_upstream(ctype, raw)
            bump(redacted=bool(pii))
            h = dict(headers or {}); h["X-Guardrail-PII"] = ",".join(pii) or "none"
            self._send_bytes(status, data, ctype, h)

        def do_GET(self):
            if self.path == "/guardrail/stats":
                with _STATS_LOCK:
                    snapshot = dict(STATS)
                return self._send(200, snapshot)
            if not self._path_ok():
                return
            self._relay(upstream + self.path, 30)

        def do_POST(self):
            if not self._path_ok():
                return
            try:
                n = int(self.headers.get("Content-Length", 0))
                if not 0 <= n <= MAX_BODY:
                    return self._send(413, {"error": "body too large"})
                body = json.loads(self.rfile.read(n))
                if not isinstance(body, dict):
                    raise BadRequest("body must be a JSON object")
                body, hits = clean_request(body)
            except BadRequest as e:
                return self._send(400, {"error": str(e)})
            except ValueError:
                return self._send(400, {"error": "invalid json"})
            bump(requests=1, sanitized=bool(hits))
            req = urllib.request.Request(upstream + self.path, json.dumps(body).encode(),
                                         {"Content-Type": "application/json"})
            self._relay(req, 300, {"X-Guardrail-Injection": ",".join(hits) or "none"})

        def log_message(self, *a):
            pass
    return H


def serve(port=8080, upstream=UPSTREAM, host="127.0.0.1"):
    srv = ThreadingHTTPServer((host, port), make_handler(upstream))
    print(f"guardrail proxy on {host}:{port} -> {upstream}")
    srv.serve_forever()


if __name__ == "__main__":
    serve(int(sys.argv[1]) if len(sys.argv) > 1 else 8080)
