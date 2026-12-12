"""Stand-alone sandbox worker service. Run it on a SEPARATE host/container from the web app:
    SANDBOX_TOKEN=... python -m hyper.sandbox.service --port 8099
The web app calls POST /analyze {"url": ...} with `Authorization: Bearer <token>` (HYPER_SANDBOX_URL / HYPER_SANDBOX_TOKEN on the app side).
The service itself never executes page code in its own process: runner.analyze() starts the isolated browser (namespaces + egress proxy)."""
import argparse
import hmac
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import runner

_SEM = threading.BoundedSemaphore(int(os.environ.get("SANDBOX_MAX_PARALLEL", "2")))


class H(BaseHTTPRequestHandler):
    server_version = "hp-sandbox"

    def _send(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b)))
        self.end_headers(); self.wfile.write(b)

    def log_message(self, *a):          # no URL/token logging
        pass

    def do_GET(self):
        if self.path == "/health":
            ok, why = runner.available()
            return self._send(200, {"ok": ok, "reason": why})
        self._send(404, {"error": "not found"})

    def do_POST(self):
        token = os.environ.get("SANDBOX_TOKEN", "")
        got = (self.headers.get("Authorization") or "").removeprefix("Bearer ").strip()
        if not token or not hmac.compare_digest(got.encode(), token.encode()):
            return self._send(401, {"error": "unauthorized"})
        if self.path != "/analyze":
            return self._send(404, {"error": "not found"})
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if n > 4096:
                return self._send(413, {"error": "too large"})
            url = json.loads(self.rfile.read(n)).get("url", "")
        except Exception:
            return self._send(400, {"error": "bad request"})
        if not _SEM.acquire(timeout=5):
            return self._send(429, {"error": "busy"})
        try:
            self._send(200, runner.analyze(url, timeout=int(os.environ.get("SANDBOX_TIMEOUT", "25"))))
        finally:
            _SEM.release()


def make_server(host="127.0.0.1", port=8099):
    return ThreadingHTTPServer((host, port), H)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--host", default="0.0.0.0"); ap.add_argument("--port", type=int, default=8099)
    a = ap.parse_args()
    if not os.environ.get("SANDBOX_TOKEN"):
        raise SystemExit("SANDBOX_TOKEN must be set")
    make_server(a.host, a.port).serve_forever()
