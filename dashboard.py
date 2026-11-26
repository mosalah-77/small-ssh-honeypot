"""A local web page for the honeypot log.
Run: python dashboard.py, then open http://127.0.0.1:8080"""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOST, PORT = "127.0.0.1", 8080  # loopback only, like the honeypot
HERE = Path(__file__).parent
LOG_FILE = HERE / "honeypot.jsonl"
FILES = {  # the only files served, so no other path on disk is reachable
    "/": ("dashboard/index.html", "text/html; charset=utf-8"),
    "/style.css": ("dashboard/style.css", "text/css; charset=utf-8"),
    "/app.js": ("dashboard/app.js", "text/javascript; charset=utf-8"),
    "/icon.svg": ("assets/icon.svg", "image/svg+xml"),
}
# only our own script runs; no framing, no <base> tricks, no form posts
CSP = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
ALLOWED_HOSTS = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}


def read_events():
    # ponytail: re-reads the whole log on every poll; fine for thousands of lines, tail it if it grows huge
    if not LOG_FILE.exists():
        return []
    events = []
    for line in LOG_FILE.read_text().splitlines():
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            pass  # a line the honeypot is still writing
    return events


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        # a web page that points its own domain at 127.0.0.1 (DNS rebinding) sends a different Host
        if self.headers.get("Host") not in ALLOWED_HOSTS:
            return self.send_error(403)
        if self.path == "/events":
            body, ctype = json.dumps(read_events()).encode(), "application/json"
        elif self.path in FILES:
            name, ctype = FILES[self.path]
            body = (HERE / name).read_bytes()
        else:
            return self.send_error(404)
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass  # the page polls every 2 seconds; don't flood the terminal


if __name__ == "__main__":
    print(f"dashboard on http://{HOST}:{PORT}", flush=True)
    try:
        ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
    except KeyboardInterrupt:
        pass
