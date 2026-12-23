"""The portal's web server, run in a sandbox of its own (D33-C6, step 65).

`purser/fronts.py` starts this in Bubblewrap with two sockets: the portal's listening
socket, already bound, and a channel to the gateway. It takes connections, refuses any
source outside the private networks, and handles TLS, HTTP, the Host and Origin checks,
the size limit and the page's own files. For everything else it passes a request on by
name and sends back the answer. It decides nothing: sessions, passkeys, views and
decisions are the gateway's (`purser/portal.py`), which checks each request again.

It holds the portal's certificate and key, and sees whatever a signed-in person sees while
they use it. It can't reach the network, the gateway's files or its operator socket.
It imports no gateway code beyond `in_sandbox.py`, the frame format and the network rule.

On the channel, in the frames of `purser/wire.py`:

    gateway  {"cert", "key", "networks", "host", "origin", "switches"}   once, first
             {"cert", "key"}                                             the certificate was renewed
             {"id", "status", "body"}                                    an answer
    here     {"ready": {"namespaces", "root"}}                           once, before any connection
             {"id", "op", "token", "item", "body"}                       a request; `item` is a view's `?id=`
             {"refused_sources": N}                                      so far, in this process
"""

from __future__ import annotations

import http.server
import json
import os
import queue
import socket
import ssl
import threading
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import networks
from .in_sandbox import CHANNEL_ENV, LISTEN_ENV, confinement, tls_context
from .wire import recv_frame, send_frame

ASSETS = Path(__file__).resolve().parent / "portal_assets"
FILES = {"/": ("index.html", "text/html; charset=utf-8"),
         "/app.js": ("app.js", "text/javascript; charset=utf-8"),
         "/style.css": ("style.css", "text/css; charset=utf-8"),
         "/manifest.webmanifest": ("manifest.webmanifest", "application/manifest+json"),
         "/icon.svg": ("icon.svg", "image/svg+xml"),
         "/sw.js": ("sw.js", "text/javascript; charset=utf-8")}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
       "img-src 'self'; manifest-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; "
       "frame-ancestors 'none'")

GET_VIEWS = {"/api/me", "/api/pending", "/api/approval", "/api/grants", "/api/accounts",
             "/api/objects", "/api/devices", "/api/push", "/api/start", "/api/agents", "/api/connect"}
SESSION_POSTS = {"/api/push/subscribe", "/api/push/unsubscribe", "/api/decide/begin", "/api/decide/finish",
                 "/api/action/begin", "/api/action/finish"}
POSTS = {"/api/signin/begin", "/api/signin/finish", "/api/signout", "/api/enroll/begin",
         "/api/enroll/finish"} | SESSION_POSTS

MAX_CONNECTIONS = 64  # and so requests waiting for the gateway at once, which holds it to that
READ_TIMEOUT = 15.0
BODY_LIMIT = 8192
TOKEN_LIMIT = 256  # a session token is 43 characters
ITEM_LIMIT = 256


class Channel:
    """The way to the gateway: one request per HTTP request, each answered by its number."""

    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.setup = recv_frame(sock)
        self.tls = tls_context(self.setup["cert"], self.setup["key"])
        self._lock = threading.Lock()  # numbers go out in order
        self._last = 0
        self._waiting: dict[int, queue.SimpleQueue] = {}
        self._refused = 0

    def ask(self, op: str, token: str = "", item: str = "", body: str = "", **named) -> tuple[int, dict]:
        answer: queue.SimpleQueue = queue.SimpleQueue()
        with self._lock:
            self._last += 1
            self._waiting[self._last] = answer
            send_frame(self.sock, {"id": self._last, "op": op, "token": token, "item": item, "body": body, **named})
        return answer.get()  # the gateway always answers, or ends this process

    def refused_source(self) -> None:
        with self._lock:
            self._refused += 1
            send_frame(self.sock, {"refused_sources": self._refused})

    def read(self) -> None:
        """Until the gateway closes its end, which ends this process."""
        try:
            while True:
                msg = recv_frame(self.sock)
                if "cert" in msg:
                    self.tls = tls_context(msg["cert"], msg["key"])
                else:
                    self._waiting.pop(msg["id"]).put((msg["status"], msg["body"]))
        finally:
            os._exit(0)


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, listener: socket.socket, channel: Channel):
        super().__init__(listener.getsockname(), handler(channel), bind_and_activate=False)
        self.socket.close()
        self.socket = listener
        self.channel = channel
        added = channel.setup["networks"]  # None: any source (a test's vulnerable build)
        self.added = None if added is None else networks.extra(added)
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)

    def process_request(self, request, client_address):
        if self.added is not None and not networks.allowed(client_address[0], self.added):
            self.shutdown_request(request)  # not a private network: before any handshake
            self.channel.refused_source()
            return
        if not self.slots.acquire(blocking=False):  # over the limit: close before any handshake
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            request.settimeout(READ_TIMEOUT)
            try:  # the TLS handshake runs on the request's own thread, not the accept loop
                request = self.channel.tls.wrap_socket(request, server_side=True)
            except (OSError, ssl.SSLError):
                self.shutdown_request(request)
                return
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        pass  # a client that went away or sent nonsense; nothing to report


def handler(channel: Channel):
    setup = channel.setup
    switches = frozenset(setup["switches"])  # a test's vulnerable build; always empty in a service

    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = "purser-portal"
        sys_version = ""
        timeout = READ_TIMEOUT

        def log_message(self, *args):
            pass

        def _send(self, status: int, body=b"", kind="text/plain; charset=utf-8"):
            if isinstance(body, (dict, list)):
                body, kind = json.dumps(body).encode(), "application/json"
            elif isinstance(body, str):
                body = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
            self.end_headers()
            self.wfile.write(body)

        def _host_ok(self) -> bool:
            return "portal_any_host" in switches or self.headers.get("Host", "") == setup["host"]

        def _token(self) -> str:
            """The bearer token, or nothing. The gateway decides whether it means anything."""
            scheme, _, token = self.headers.get("Authorization", "").partition(" ")
            return token if scheme == "Bearer" and len(token) <= TOKEN_LIMIT else ""

        def do_GET(self):
            if not self._host_ok():
                return self._send(403, "Not here.")
            url = urlparse(self.path)
            if url.path in FILES:  # the page itself: no data in it, so no session needed
                name, kind = FILES[url.path]
                return self._send(200, (ASSETS / name).read_bytes(), kind)
            if url.path not in GET_VIEWS:
                return self._send(404, "Not found.")
            query = parse_qs(url.query)
            named = ({"person": query["person"][0]} if "person" in query
                     and switches & {"portal_no_session", "portal_other_persons_view"} else {})
            return self._send(*channel.ask(url.path, self._token(), query.get("id", [""])[0][:ITEM_LIMIT], **named))

        def _refuse(self):
            self.send_response(405)
            self.send_header("Allow", "GET, POST")
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _refuse

        def _same_origin(self) -> bool:
            if "portal_no_origin_check" in switches:
                return True
            return self.headers.get("X-Purser-Portal") == "1" and self.headers.get("Origin") == setup["origin"]

        def do_POST(self):
            if not self._host_ok():
                return self._send(403, "Not here.")
            path = urlparse(self.path).path
            if path not in POSTS:
                return self._refuse()
            if not self._same_origin():
                return self._send(403, "Only the portal itself may ask.")
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return self._send(400, "A JSON object, please.")
            if not 0 <= length <= BODY_LIMIT:
                return self._send(413, "Too large.")
            try:
                body = self.rfile.read(length).decode()
            except UnicodeDecodeError:
                return self._send(400, "A JSON object, please.")
            return self._send(*channel.ask(path, self._token(), body=body))  # the gateway parses it

    return Handler


def main() -> None:
    channel = Channel(socket.socket(fileno=int(os.environ[CHANNEL_ENV])))
    server = Server(socket.socket(fileno=int(os.environ[LISTEN_ENV])), channel)
    send_frame(channel.sock, {"ready": confinement()})
    threading.Thread(target=channel.read, daemon=True).start()
    server.serve_forever()
