"""Webhook relay for local demos: forwards ONLY `POST /webhooks/github` to the orchestrator.

Run a public tunnel (e.g. `cloudflared tunnel --url http://127.0.0.1:8787`) against this relay
instead of the app itself, so the internet can reach the HMAC-signed webhook and nothing else:
the UI and /api stay on localhost. Standard library only.

    python scripts/webhook_relay.py            # listens on 127.0.0.1:8787 -> http://localhost:8000
"""
from __future__ import annotations

import os
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TARGET = os.environ.get("RELAY_TARGET", "http://localhost:8000").rstrip("/")
PORT = int(os.environ.get("RELAY_PORT", "8787"))
PATH = "/webhooks/github"
MAX_BODY = 10 * 1024 * 1024
FORWARD_HEADERS = ("Content-Type", "X-Hub-Signature-256", "X-GitHub-Event", "X-GitHub-Delivery",
                   "X-GitHub-Hook-ID", "User-Agent")


class Relay(BaseHTTPRequestHandler):
    server_version = "cg-webhook-relay"

    def _reply(self, code: int, body: bytes, ctype: str = "application/json") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802 (http.server naming)
        if self.path.split("?")[0] != PATH:
            return self._reply(404, b'{"detail":"not found"}')
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_BODY:
            return self._reply(413 if length > MAX_BODY else 400, b'{"detail":"bad body size"}')
        body = self.rfile.read(length)
        headers = {h: self.headers[h] for h in FORWARD_HEADERS if self.headers.get(h)}
        req = urllib.request.Request(TARGET + PATH, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                self._reply(resp.status, resp.read(), resp.headers.get("Content-Type", "application/json"))
        except urllib.error.HTTPError as exc:
            self._reply(exc.code, exc.read(), exc.headers.get("Content-Type", "application/json"))
        except OSError:
            self._reply(502, b'{"detail":"orchestrator unreachable"}')

    def do_GET(self) -> None:  # noqa: N802
        self._reply(404, b'{"detail":"not found"}')

    do_PUT = do_DELETE = do_PATCH = do_GET

    def log_message(self, fmt: str, *args) -> None:
        print(f"[relay] {self.address_string()} {fmt % args}", flush=True)


if __name__ == "__main__":
    print(f"[relay] forwarding POST {PATH} on 127.0.0.1:{PORT} -> {TARGET}{PATH}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", PORT), Relay).serve_forever()
