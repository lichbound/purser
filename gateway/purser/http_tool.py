"""The HTTP tool: endpoints in grants, requests the gateway makes, credentials agents never see.

A grant's `endpoints` are strings like

    POST https://api.example.com/v1/invoices/

A request is in scope if its method, scheme, host, and port equal an
endpoint's, and its path is the endpoint's path or lies under it at a
segment boundary (`/v1/invoices` covers `/v1/invoices/7`, not
`/v1/invoices-admin`). A derived grant's endpoints must each lie under one
of its parent's.

Paths are checked strictly, because the server will interpret them: no
`.` or `..` segments, no empty segments, no backslashes, and no
percent-encoded `.`, `/`, or `\\`. Agents may send only a few harmless
headers; the gateway adds the origin's credential itself, sends an
`Idempotency-Key` (the decision ID, prefixed with the gateway's own
instance ID), never follows redirects, and redacts
the credential from whatever comes back. Plain `http` is allowed only to
loopback hosts, so a credential never crosses a network unencrypted.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import re
import socket
import ssl
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .deadline import Deadline
from .receiver import LostAck, Rejected

METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
ALLOWED_HEADERS = {"content-type", "accept"}
LOOPBACK = {"127.0.0.1", "localhost"}
MAX_BODY = 1_000_000
MAX_RESPONSE = 64_000
RESPONSE_HEADERS = ("content-type", "location", "retry-after")
HOST = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*")
PATH_CHARS = re.compile(r"/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*")
QUERY_CHARS = re.compile(r"[A-Za-z0-9._~!$&'()*+,;=:@%/?-]*")
ENCODED_TRICKS = re.compile(r"%(2e|2f|5c)", re.IGNORECASE)


class HttpError(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Endpoint:
    method: str
    scheme: str
    host: str
    port: int
    path: str

    @property
    def origin(self) -> str:
        return _origin(self.scheme, self.host, self.port)


def _origin(scheme: str, host: str, port: int) -> str:
    default = {"https": 443, "http": 80}[scheme]
    return f"{scheme}://{host}" + ("" if port == default else f":{port}")


def _clean_path(path: str) -> bool:
    if not PATH_CHARS.fullmatch(path) or ENCODED_TRICKS.search(path):
        return False
    segments = path.split("/")[1:]
    # A trailing slash leaves one empty last segment; any other empty segment is "//".
    inner = segments[:-1] if segments and segments[-1] == "" else segments
    return all(s not in ("", ".", "..") for s in inner)


def _split(url: str) -> tuple[str, str, int, str, str]:
    """Scheme, host, port, path, query of an absolute URL, strictly."""
    if not isinstance(url, str) or not url.isascii() or any(c.isspace() or ord(c) < 32
                                                           for c in url) or "\\" in url:
        raise HttpError("bad_url")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise HttpError("bad_url") from None
    host = parts.hostname or ""
    if (parts.scheme not in ("http", "https") or parts.username is not None
            or parts.password is not None or parts.fragment or "#" in url
            or not HOST.fullmatch(host) or parts.netloc.lower() != (
                host if parts.port is None else f"{host}:{parts.port}")):
        raise HttpError("bad_url")
    if parts.scheme == "http" and host not in LOOPBACK:
        raise HttpError("plaintext_not_loopback")
    port = port or {"https": 443, "http": 80}[parts.scheme]
    path = parts.path or "/"
    if not _clean_path(path) or not QUERY_CHARS.fullmatch(parts.query):
        raise HttpError("bad_path")
    return parts.scheme, host, port, path, parts.query


def parse_endpoint(text: str) -> Endpoint:
    if not isinstance(text, str) or " " not in text:
        raise HttpError("bad_endpoint")
    method, url = text.split(" ", 1)
    if method not in METHODS:
        raise HttpError("bad_endpoint")
    scheme, host, port, path, query = _split(url)
    if query:
        raise HttpError("bad_endpoint")
    return Endpoint(method, scheme, host, port, path)


def _under(path: str, prefix: str, loose: bool = False) -> bool:
    if loose:
        return path.startswith(prefix)
    return path == prefix or path.startswith(prefix if prefix.endswith("/") else prefix + "/")


def covers(parent: Endpoint, child: Endpoint) -> bool:
    return (parent.method, parent.scheme, parent.host, parent.port) == (
        child.method, child.scheme, child.host, child.port) and _under(child.path, parent.path)


def endpoints_within(parent: frozenset[str], child: frozenset[str]) -> bool:
    """Every endpoint of a child grant lies under one of its parent's."""
    try:
        theirs = [parse_endpoint(e) for e in parent]
        mine = [parse_endpoint(e) for e in child]
    except HttpError:
        return False
    return all(any(covers(p, c) for p in theirs) for c in mine)


@dataclass
class HttpRequest:
    method: str
    scheme: str
    host: str
    port: int
    path: str
    query: str
    headers: dict = field(default_factory=dict)
    body: bytes = b""
    account: str | None = None

    @property
    def origin(self) -> str:
        return _origin(self.scheme, self.host, self.port)

    @property
    def url(self) -> str:
        return self.origin + self.path + (f"?{self.query}" if self.query else "")

    @property
    def target(self) -> str:
        return self.path + (f"?{self.query}" if self.query else "")

    def fingerprint(self) -> str:
        fields = [self.method, self.url, sorted(self.headers.items()),
                  hashlib.sha256(self.body).hexdigest()]
        if self.account is not None:
            fields.append(self.account)
        return "http:" + hashlib.sha256(json.dumps(fields).encode()).hexdigest()

    def summary(self) -> dict:
        return {"method": self.method, "url": self.url, "headers": dict(sorted(self.headers.items())),
                "body_sha256": hashlib.sha256(self.body).hexdigest(), "size": len(self.body),
                **({"account": self.account} if self.account is not None else {})}


def parse_request(method, url, headers, body, *, loose: bool = False) -> HttpRequest:
    if method not in METHODS:
        raise HttpError("schema")
    if not isinstance(headers, dict) or not isinstance(body, bytes) or len(body) > MAX_BODY:
        raise HttpError("schema")
    if loose:  # the `loose_paths` control: take the URL as given
        parts = urlsplit(url)
        scheme, host = parts.scheme, parts.hostname or ""
        port, path, query = parts.port or {"https": 443}.get(scheme, 80), parts.path, parts.query
    else:
        scheme, host, port, path, query = _split(url)
    clean = {}
    for k, v in headers.items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise HttpError("schema")
        if k.lower() not in ALLOWED_HEADERS:
            raise HttpError("header_not_allowed")
        if not v.isascii() or any(ord(c) < 32 or ord(c) == 127 for c in v):
            raise HttpError("header_injection")
        clean[k.lower()] = v
    return HttpRequest(method, scheme, host, port, path, query, clean, body)


def in_scope(req: HttpRequest, endpoints, loose: bool = False) -> bool:
    for text in endpoints:
        try:
            e = parse_endpoint(text)
        except HttpError:
            continue  # an endpoint that doesn't parse authorizes nothing
        if ((e.method, e.scheme, e.host, e.port) == (req.method, req.scheme, req.host, req.port)
                and _under(req.path, e.path, loose)):
            return True
    return False


@dataclass
class Credential:
    header: str
    value: str
    idempotent: bool = False  # the origin honors Idempotency-Key, so a resend is safe
    window: float | None = None  # ...for this many seconds after the first send (D29); None: no limit
    reference: str | None = None
    version: int | None = None


def redact(data: bytes, secret: str | None) -> bytes:
    """Remove the credential, and each long part of it ("Bearer <token>": the token too)."""
    if not secret:
        return data
    parts = [secret] + [p for p in secret.split() if len(p) >= 8]
    for part in sorted(parts, key=len, reverse=True):
        data = data.replace(part.encode(), b"[redacted]")
    return data


class HttpClient:
    """Makes the request. Connecting is separate from sending, so a refused
    connection is evidence nothing was sent; anything after is uncertain.

    Two deadlines of `timeout` each, not just a timeout per socket operation:
    connecting (TCP and TLS) must finish within one, and sending the request
    and reading the whole reply within the other. A server can't stretch an
    exchange past `2 * timeout` by answering a byte at a time, so the gateway
    can tell clients how long a request may take (`hello`'s `effect_seconds`).
    """

    def __init__(self, timeout: float = 5.0, follow_redirects: bool = False,
                 deadlines: bool = True):
        self.timeout = timeout
        self.follow_redirects = follow_redirects  # only for the `follow_redirects` control
        self.deadlines = deadlines  # off only for the `no_effect_deadline` control

    @property
    def effect_seconds(self) -> float:
        return 2 * self.timeout

    def _connect(self, req: HttpRequest):
        cls = http.client.HTTPSConnection if req.scheme == "https" else http.client.HTTPConnection
        context = ssl.create_default_context() if req.scheme == "https" else None
        conn = cls(req.host, req.port, timeout=self.timeout,
                   **({"context": context} if context else {}))
        if not self.deadlines:
            try:
                conn.connect()
            except (OSError, ssl.SSLError) as e:
                raise Rejected(f"{req.origin}: {e}") from None
            return conn
        guard = None
        handle = {}  # a duplicate of the connection: TLS wrapping takes over the original
        deadline = Deadline(self.timeout, lambda: handle.get("sock"))
        try:
            sock = socket.create_connection((req.host, req.port), timeout=deadline.left())
            handle["sock"] = guard = sock.dup()
            if context is not None:
                sock.settimeout(deadline.left())
                sock = context.wrap_socket(sock, server_hostname=req.host)
            deadline.left()  # a handshake the guard cut short may still have returned
            conn.sock = sock
        except (OSError, ssl.SSLError) as e:
            raise Rejected(f"{req.origin}: {e}") from None
        finally:
            deadline.cancel()
            if guard is not None:
                guard.close()
        return conn

    def connect(self, req: HttpRequest):
        """Open the connection (and TLS). Nothing of the request is sent yet."""
        return self._connect(req)

    def send(self, req: HttpRequest, credential: Credential | None, idem: str):
        """Connect and transmit; returns a waiter that reads the response."""
        return self.transmit(self._connect(req), req, credential, idem)

    def transmit(self, conn, req: HttpRequest, credential: Credential | None, idem: str):
        """Send the request on an open connection; returns a waiter that reads the response."""
        headers = dict(req.headers)
        headers["Idempotency-Key"] = idem
        if credential is not None:
            headers[credential.header] = credential.value
        sock = conn.sock  # kept: getresponse may drop the connection's reference
        # Sending and the whole reply share one deadline; at it, the connection is shut.
        deadline = Deadline(self.timeout, lambda: sock, active=self.deadlines)
        try:
            conn.request(req.method, req.target, body=req.body or None, headers=headers)
        except (OSError, http.client.HTTPException) as e:
            deadline.cancel()
            conn.close()
            raise LostAck(str(e)) from None

        def wait() -> dict:
            try:
                resp = conn.getresponse()
                # Past the limit, so a secret at the edge is redacted whole.
                body, limit = b"", MAX_RESPONSE + 4096
                while len(body) < limit and not resp.isclosed():  # closed once fully read
                    part = resp.read1(limit - len(body))
                    if not part:
                        break
                    body += part
                if deadline.fired:  # cut off: what arrived may be incomplete
                    raise socket.timeout("deadline passed")
                got = {"status": resp.status,
                       "headers": {h: resp.getheader(h) for h in RESPONSE_HEADERS
                                   if resp.getheader(h) is not None},
                       "body": body}
            except (OSError, http.client.HTTPException, socket.timeout) as e:
                raise LostAck(str(e)) from None
            finally:
                deadline.cancel()
                conn.close()
            if self.follow_redirects and 300 <= got["status"] < 400 and "location" in got["headers"]:
                nxt = urlsplit(got["headers"]["location"])
                follow = HttpRequest(req.method, nxt.scheme, nxt.hostname, nxt.port or 80,
                                     nxt.path or "/", nxt.query, req.headers, req.body)
                return self.send(follow, credential, idem)()
            return got

        return wait


def service_outcome(status: int) -> str:
    """What the service said, as distinct from whether the request was delivered.

    A delivered request (`accepted`) can still have been refused or failed by
    the service. Callers must not read `accepted` as success.
    """
    if 200 <= status < 300:
        return "succeeded"
    if 300 <= status < 400:
        return "redirected"
    if 400 <= status < 500:
        return "refused"
    return "failed"


def finish(got: dict, credential: Credential | None, redacting: bool = True,
           truncate_first: bool = False) -> dict:
    """What the agent sees: status, a few headers, and the body, without the credential.

    Redact, then truncate: cutting first can split a credential at the limit,
    and its first part would no longer match. The client reads past the limit,
    so a credential that starts before it is there whole.
    """
    secret = credential.value if (credential and redacting) else None
    body = got["body"]
    shown = (redact(body[:MAX_RESPONSE], secret) if truncate_first
             else redact(body, secret)[:MAX_RESPONSE])
    return {"status": got["status"], "service": service_outcome(got["status"]),
            "headers": {k: redact(v.encode(), secret).decode("latin-1")
                        for k, v in got["headers"].items()},
            "body": shown, "truncated": len(body) > MAX_RESPONSE}
