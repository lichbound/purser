"""The operator pane (D28, phases 2-3): a local web page over the operator socket.

    purser-admin pane [--port 8760]

It prints a link with a random token in its fragment (`/#token=...`), which
a browser never sends to any server. The page keeps the token in
`sessionStorage` (scoped to this exact origin, port included) and sends it
as `Authorization: Bearer ...` with every data request; without it, every
`/api` path gets nothing. **No cookie is used:** cookies are scoped to a
host name, not a port, so any other server on localhost would receive one.
The page itself (HTML, script, style) carries no data and needs no token.
It listens on 127.0.0.1 only, and answers only requests whose Host
is localhost, so another site can't reach it by rebinding a name to
127.0.0.1. Its data comes from the operator socket's `view.*` operations,
the same records the tests check.

**It may only stop or observe** (D28, decision 4). Its five actions are
POSTs to `/api/act/<action>`: settle now, open pairing, emergency stop (a
typed "stop"), revoke a session (the agent's name typed), and sign everyone,
or one person, out of the portal (a typed "sign out"; D33-C4). Beside the
portal (D33-C4) it also shows the portal's sessions and notices and every
person's devices, and links to the portal, which never links back. Each needs
the token, a localhost Host, an Origin naming the pane itself, and the
header `X-Purser-Pane: act`, which a form on another site can't send. None
can start an effect or touch a credential; the service journals each as
the operator's. Credentials, recovery, documents and restarts stay in the CLI.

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
API = {"/api/status": "status", "/api/grants": "view.grants", "/api/effects": "view.effects",
       "/api/approvals": "view.approvals", "/api/agents": "view.agents", "/api/accounts": "view.accounts",
       "/api/portal": "view.portal", "/api/devices": "view.devices"}
FILES = {"/": ("index.html", "text/html; charset=utf-8"),
         "/app.js": ("app.js", "text/javascript; charset=utf-8"),
         "/style.css": ("style.css", "text/css; charset=utf-8")}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
       "img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")

# Vulnerable controls, for tests only: each removes one protection.
VULNERABILITIES = frozenset({
    "pane_no_token",  # any data request is served, with the token or without it
    "pane_any_host",  # any Host header is accepted (DNS rebinding reaches the pane)
    "pane_no_origin_check",  # an action is taken without checking its Origin or header (CSRF)
    "pane_account_mutation",  # expose an account mutation outside the CLI (D30 control)
    "pane_rounded_budgets",  # send integers beyond JavaScript's exact range as numbers
    "pane_signout_unconfirmed",  # signing people out of the portal needs no typed confirmation (D33-C4)
})
ACTIONS = {"settle", "pair", "stop", "revoke_session", "portal_signout"}
BODY_LIMIT = 4096


def _browser_numbers(value):
    """Keep SQLite's full integer range exact when a browser parses the JSON."""
    if type(value) is int and abs(value) > 9007199254740991:
        return str(value)
    if isinstance(value, dict):
        return {k: _browser_numbers(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_browser_numbers(v) for v in value]
    return value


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
            scheme, _, given = self.headers.get("Authorization", "").partition(" ")
            return scheme == "Bearer" and hmac.compare_digest(given.encode(), token.encode())

        def do_GET(self):
            if not self._host_ok():
                return self._send(403, b"Not here.")
            url = urlparse(self.path)
            if url.path in FILES:  # the page itself: no data in it, so no token needed
                name, kind = FILES[url.path]
                return self._send(200, (ASSETS / name).read_bytes(), kind)
            if not self._signed_in():
                return self._send(401, b"Not signed in. Use the link purser-admin pane printed.")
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
            shown = result if "pane_rounded_budgets" in vulns else _browser_numbers(result)
            return self._send(200, json.dumps(shown).encode(), "application/json")

        def _refuse(self):
            self._send(405, b"The pane only reads, and stops.", headers=[("Allow", "GET, POST")])

        do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _refuse

        def _same_origin(self) -> bool:
            if "pane_no_origin_check" in vulns:
                return True
            return (self.headers.get("X-Purser-Pane") == "act"
                    and self.headers.get("Origin") == f"http://{self.headers.get('Host', '')}")

        def do_POST(self):
            if not self._host_ok():
                return self._send(403, b"Not here.")
            url = urlparse(self.path)
            action = url.path.removeprefix("/api/act/")
            actions = ACTIONS | ({"revoke_account"} if "pane_account_mutation" in vulns else set())
            if not url.path.startswith("/api/act/") or action not in actions:
                return self._refuse()
            if not self._signed_in():
                return self._send(401, b"Not signed in.")
            if not self._same_origin():
                return self._send(403, b"Only the pane itself may act.")
            length = int(self.headers.get("Content-Length") or 0)
            if length > BODY_LIMIT:
                return self._send(413, b"Too large.")
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
                if not isinstance(body, dict):
                    raise ValueError
            except ValueError:
                return self._send(400, b"A JSON object, please.")
            try:
                result = act(state, action, body, vulns)
            except ValueError as exc:
                return self._send(400, json.dumps({"error": str(exc)}).encode(), "application/json")
            except AdminError as exc:
                return self._send(409, json.dumps({"error": str(exc)}).encode(), "application/json")
            return self._send(200, json.dumps(result).encode(), "application/json")

    return Handler


def act(state: Path, action: str, body: dict, vulns=()) -> dict:
    """One stop-or-observe action, through the operator socket (which journals it)."""
    if action == "settle":
        return {"settled": request(state, "reconcile")["records"]}
    if action == "revoke_account" and "pane_account_mutation" in vulns:
        name = body.get("account")
        if not isinstance(name, str) or body.get("confirm") != name:
            raise ValueError("type the account name to confirm")
        return request(state, "account.revoke", name=name)
    if action == "portal_signout":  # a stop: ends portal sessions, starts nothing (D33-C4)
        person = body.get("person")
        if person is not None and (not isinstance(person, str) or not person):
            raise ValueError("name a person, or none for everyone")
        if body.get("confirm") != "sign out" and "pane_signout_unconfirmed" not in vulns:
            raise ValueError('type "sign out" to confirm')
        return request(state, "portal.signout", **({"person": person} if person else {}))
    if action == "pair":
        person = body.get("person")
        if not isinstance(person, str) or not person:
            raise ValueError("name the person to pair")
        return request(state, "pair.open", peer=person)
    if action == "stop":
        if body.get("confirm") != "stop":
            raise ValueError('type "stop" to confirm')
        target = body.get("grant")
        roots = [r["grant"] for r in request(state, "root.list")["roots"] if r["status"] == "active"]
        chosen = roots if target == "all" else [target] if target in roots else None
        if not chosen:
            raise ValueError("no such active root grant")
        for gid in chosen:
            request(state, "root.revoke", grant=gid)
        return {"revoked": chosen}
    peer = body.get("peer")  # revoke_session
    if not isinstance(peer, str) or not peer or body.get("confirm") != peer:
        raise ValueError("type the agent's name to confirm")
    request(state, "session.revoke", peer=peer)
    return {"revoked_session": peer}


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
    announce(f"Operator pane: http://localhost:{port_box[0]}/#token={token}")
    announce("Open the link in each new browser tab; Ctrl-C stops the pane.")
    sys.stdout.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
