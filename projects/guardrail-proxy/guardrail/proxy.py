"""Reverse proxy: sanitize prompts in, redact PII out. Non-streaming only
(stream is forced to false so responses can be scanned whole)."""
import json, os, sys, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from .scan import sanitize_prompt, redact_pii

UPSTREAM = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")
MAX_BODY = 1 << 20  # 1 MiB request cap
STATS = {"requests": 0, "sanitized": 0, "redacted": 0}


def clean_request(body):
    hits = []
    if isinstance(body.get("prompt"), str):
        body["prompt"], h = sanitize_prompt(body["prompt"]); hits += h
    for m in body.get("messages", []) or []:
        if isinstance(m, dict) and m.get("role") != "assistant" and isinstance(m.get("content"), str):
            m["content"], h = sanitize_prompt(m["content"]); hits += h
    body["stream"] = False
    return body, hits


def clean_response(body):
    counts = {}
    def add(c):
        for k, v in c.items():
            counts[k] = counts.get(k, 0) + v
    if isinstance(body.get("response"), str):
        body["response"], c = redact_pii(body["response"]); add(c)
    msg = body.get("message")
    if isinstance(msg, dict) and isinstance(msg.get("content"), str):
        msg["content"], c = redact_pii(msg["content"]); add(c)
    return body, counts


def make_handler(upstream):
    class H(BaseHTTPRequestHandler):
        def _send(self, code, obj, headers=None):
            data = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers(); self.wfile.write(data)

        def _path_ok(self):
            # Must be an origin-form path; otherwise "@host" or "//host" style
            # request targets could redirect the upstream URL (SSRF).
            if self.path.startswith("/") and not self.path.startswith("//"):
                return True
            self._send(400, {"error": "bad path"})
            return False

        def do_GET(self):
            if self.path == "/guardrail/stats":
                return self._send(200, STATS)
            if not self._path_ok():
                return
            try:
                with urllib.request.urlopen(upstream + self.path, timeout=30) as r:
                    self._send(r.status, json.loads(r.read()))
            except Exception as e:
                self._send(502, {"error": str(e)})

        def do_POST(self):
            if not self._path_ok():
                return
            try:
                n = int(self.headers.get("Content-Length", 0))
                if not 0 <= n <= MAX_BODY:
                    return self._send(413, {"error": "body too large"})
                body = json.loads(self.rfile.read(n))
                if not isinstance(body, dict):
                    raise ValueError
            except ValueError:
                return self._send(400, {"error": "invalid json"})
            STATS["requests"] += 1
            body, hits = clean_request(body)
            req = urllib.request.Request(upstream + self.path, json.dumps(body).encode(),
                                         {"Content-Type": "application/json"})
            try:
                with urllib.request.urlopen(req, timeout=300) as r:
                    resp = json.loads(r.read())
            except Exception as e:
                return self._send(502, {"error": str(e)})
            if not isinstance(resp, dict):
                return self._send(502, {"error": "unexpected upstream response"})
            resp, pii = clean_response(resp)
            STATS["sanitized"] += bool(hits); STATS["redacted"] += bool(pii)
            self._send(200, resp, {"X-Guardrail-Injection": ",".join(hits) or "none",
                                   "X-Guardrail-PII": ",".join(pii) or "none"})

        def log_message(self, *a):
            pass
    return H


def serve(port=8080, upstream=UPSTREAM, host="127.0.0.1"):
    srv = ThreadingHTTPServer((host, port), make_handler(upstream))
    print(f"guardrail proxy on {host}:{port} -> {upstream}")
    srv.serve_forever()


if __name__ == "__main__":
    serve(int(sys.argv[1]) if len(sys.argv) > 1 else 8080)
