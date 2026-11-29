"""A tiny localhost app used to test the live probe, in two modes:

  vulnerable=True   fails every live check (open Supabase-style API, serves /.env,
                    no security headers, wildcard CORS with credentials, open /api/users)
  vulnerable=False  the hardened version: empty results, 404s, full headers, auth required

It binds to 127.0.0.1 on an ephemeral port and serves only GET. Nothing here is a
real secret or a real service; it exists so the probe has a controlled target and
no external site is ever touched. Standard library only.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FAKE_ENV = "API_TOKEN=demo-not-a-real-token\nDB_PASSWORD=demo-not-real\n"
FAKE_ROW = [{"id": 1, "email": "demo@example.com", "created_at": "2026-01-01"}]
SWAGGER = {"swagger": "2.0", "definitions": {"users": {}, "notes": {}}}
SEC_HEADERS = {
    "Content-Security-Policy": "default-src 'self'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Strict-Transport-Security": "max-age=63072000",
}


def make_handler(vulnerable: bool):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):  # quiet
            pass

        def _send(self, status, body="", ctype="application/json", headers=None):
            data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            path = self.path.split("?")[0]
            if path == "/":
                h = {"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"} \
                    if vulnerable else dict(SEC_HEADERS)
                return self._send(200, "<!doctype html><title>demo</title>", "text/html", h)
            if path == "/rest/v1/" or path == "/rest/v1":
                return self._send(200, SWAGGER)  # lists table names (both modes)
            if path.startswith("/rest/v1/"):
                return self._send(200, FAKE_ROW if vulnerable else [])  # RLS off vs on
            if path in ("/.env", "/.git/config", "/.git/HEAD", "/config.json", "/app.js.map"):
                if not vulnerable:
                    return self._send(404, {"error": "not found"})
                body = FAKE_ENV if path == "/.env" else ("[core]\n" if ".git" in path else '{"apiKey":"demo"}')
                return self._send(200, body, "text/plain")
            if path.startswith("/api/"):
                return self._send(200, FAKE_ROW) if vulnerable else self._send(401, {"error": "unauthorized"})
            return self._send(404, {"error": "not found"})

    return Handler


def start(vulnerable: bool = True):
    """Start the server on 127.0.0.1:<ephemeral>. Returns (httpd, base_url). Call httpd.shutdown() to stop."""
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(vulnerable))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, f"http://127.0.0.1:{httpd.server_address[1]}"
