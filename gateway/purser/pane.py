"""The read-only operator pane (D28, phase 2): a local web page over the operator socket.

    purser-admin pane [--port 8760]

It prints a one-time link with a random token. Opening the link sets a
cookie (HttpOnly, SameSite=Strict) and every request without it gets
nothing. It listens on 127.0.0.1 only, and answers only requests whose Host
is localhost, so another site can't reach it by rebinding a name to
127.0.0.1. It serves GET only: nothing on the page can change the service.
Its data comes from the operator socket's `view.*` operations, the same
records the tests check; it adds no route to authority.

The page's own code builds every agent-supplied string (a mail subject, a
URL) as text, never as HTML, and the Content Security Policy allows only
the pane's own script and style.
"""

from __future__ import annotations

import hmac
import http.server
import json
import secrets
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .admin import AdminError, request

ASSETS = Path(__file__).resolve().parent / "pane_assets"
COOKIE = "purser_pane"
API = {"/api/status": "status", "/api/grants": "view.grants", "/api/effects": "view.effects",
       "/api/approvals": "view.approvals", "/api/agents": "view.agents"}
FILES = {"/": ("index.html", "text/html; charset=utf-8"),
         "/app.js": ("app.js", "text/javascript; charset=utf-8"),
         "/style.css": ("style.css", "text/css; charset=utf-8")}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
       "img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")

# Vulnerable controls, for tests only: each removes one protection.
VULNERABILITIES = frozenset({
    "pane_no_token",  # any request is served, signed in or not
    "pane_any_host",  # any Host header is accepted (DNS rebinding reaches the pane)
})


def make_handler(state: Path, token: str, port_box: list, vulns=frozenset()):
    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = "purser-pane"
        sys_version = ""

        def log_message(self, *args):
            pass

        def _send(self, status: int, body: bytes = b"", kind="text/plain; charset=utf-8", headers=()):
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", CSP)
            for k, v in headers:
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _host_ok(self) -> bool:
            if "pane_any_host" in vulns:
                return True
            port = port_box[0]
            return self.headers.get("Host", "") in {f"localhost:{port}", f"127.0.0.1:{port}",
                                                     f"[::1]:{port}"}

        def _signed_in(self) -> bool:
            if "pane_no_token" in vulns:
                return True
            for part in self.headers.get("Cookie", "").split(";"):
                name, _, value = part.strip().partition("=")
                if name == COOKIE and hmac.compare_digest(value.encode(), token.encode()):
                    return True
            return False

        def do_GET(self):
            if not self._host_ok():
                return self._send(403, b"Not here.")
            url = urlparse(self.path)
            if url.path == "/login":
                given = parse_qs(url.query).get("token", [""])[0]
                if hmac.compare_digest(given.encode(), token.encode()):
                    return self._send(303, headers=[
                        ("Location", "/"),
                        ("Set-Cookie", f"{COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/")])
                return self._send(401, b"Not signed in.")
            if not self._signed_in():
                return self._send(401, b"Not signed in. Use the link purser-admin pane printed.")
            if url.path in FILES:
                name, kind = FILES[url.path]
                return self._send(200, (ASSETS / name).read_bytes(), kind)
            if url.path == "/api/journal":
                after = parse_qs(url.query).get("after", ["0"])[0]
                return self._api("view.journal", after=int(after) if after.isdigit() else 0, limit=500)
            if url.path in API:
                return self._api(API[url.path])
            return self._send(404, b"Not found.")

        def _api(self, op: str, **args):
            try:
                result = request(state, op, **args)
            except AdminError as exc:
                return self._send(503, json.dumps({"error": str(exc)}).encode(), "application/json")
            return self._send(200, json.dumps(result).encode(), "application/json")

        def _refuse(self):
            self._send(405, b"The pane is read-only.", headers=[("Allow", "GET")])

        do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _refuse

    return Handler


def serve(state: Path, port: int = 8760, vulns=(), announce=print) -> None:
    unknown = set(vulns) - VULNERABILITIES
    if unknown:
        raise ValueError(f"unknown vulnerabilities: {sorted(unknown)}")
    request(state, "status")  # fail now, plainly, if the service isn't running
    token = secrets.token_urlsafe(24)
    port_box = [port]
    server = http.server.ThreadingHTTPServer(("127.0.0.1", port),
                                             make_handler(state, token, port_box, frozenset(vulns)))
    port_box[0] = server.server_address[1]
    announce(f"Operator pane (read-only): http://localhost:{port_box[0]}/login?token={token}")
    announce("The link works once per browser session; Ctrl-C stops the pane.")
    sys.stdout.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
