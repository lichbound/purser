"""Purser's wire protocol, from the client's side: frames, pinned TLS, signed requests.

`gateway/protocol.md` is the contract. This module never imports the
gateway's own code, so a client built on it shares nothing with the
gateway but the protocol.

Two transports carry the same requests:

- `LocalTransport`: an already-connected socket the launcher handed over
  (a sandboxed agent). The connection itself is the identity.
- `RemoteTransport`: TCP and TLS 1.3 to the gateway's remote listener. The
  certificate must match a pinned SHA-256 fingerprint before anything is
  sent, and every request is signed with the agent's session key.

Neither transport ever resends. If a connection fails during a request,
the reply is lost: the request may or may not have taken effect, and only
the caller can decide to repeat it with the same operation ID.
"""

from __future__ import annotations

import base64
import hashlib
import itertools
import json
import re
import socket
import ssl
import struct
from typing import Callable

MAX_FRAME = 1 << 20
REMOTE_PREFIX = b"purser-remote-v1\n"
PEER = re.compile(r"[A-Za-z0-9_-]{1,64}")
FINGERPRINT = re.compile(r"[0-9a-f]{64}")


class ConnectionLost(ConnectionError):
    """The connection failed during a request: its reply is lost."""


class NotSent(ConnectionError):
    """Connecting failed before any byte of the request was sent: it had no effect."""


class CertificateRefused(ssl.SSLError):
    """The gateway's certificate isn't the pinned one. Nothing was sent."""


def send_frame(sock, obj: dict) -> None:
    body = json.dumps(obj).encode()
    if len(body) > MAX_FRAME:
        raise ValueError("frame too large")
    sock.sendall(struct.pack(">I", len(body)) + body)


def recv_frame(sock) -> dict:
    def exact(n: int) -> bytes:
        out = b""
        while len(out) < n:
            chunk = sock.recv(n - len(out))
            if not chunk:
                raise ConnectionLost("connection closed")
            out += chunk
        return out

    (length,) = struct.unpack(">I", exact(4))
    if length > MAX_FRAME:
        raise ConnectionLost("frame too large")
    value = json.loads(exact(length))
    if not isinstance(value, dict):
        raise ConnectionLost("frame is not an object")
    return value


def signed_message(challenge: bytes, seq: int, peer: str, req: bytes) -> bytes:
    """What a session key signs: the protocol's `purser-remote-v1` message."""
    if not PEER.fullmatch(peer):
        raise ValueError("invalid peer name")
    return b"".join([REMOTE_PREFIX, base64.b64encode(challenge), b"\n", str(seq).encode(), b"\n",
                     peer.encode(), b"\n", req])


def normalize_fingerprint(value: str) -> str:
    fingerprint = value.replace(":", "").replace(" ", "").lower()
    if not FINGERPRINT.fullmatch(fingerprint):
        raise ValueError("a certificate fingerprint is 64 hex digits")
    return fingerprint


def fingerprint_of(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


def pinned_connect(address: str, fingerprint: str, *, timeout: float = 30.0,
                   connector: Callable[[], socket.socket] | None = None,
                   pin: bool = True) -> ssl.SSLSocket:
    """TLS 1.3 to `host:port`, accepted only if its certificate has this fingerprint.

    The exact certificate stands in for a CA and a host name: it's checked
    after the handshake and before any byte of a request, key, or code is
    sent. `connector` supplies the raw socket (a confined agent's dialer).
    `pin=False` is the SDK's `unpinned` vulnerable control, for tests only.
    """
    expected = normalize_fingerprint(fingerprint)
    host, port = address.rsplit(":", 1)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # replaced by the exact pin below
    raw = connector() if connector is not None else socket.create_connection((host, int(port)),
                                                                              timeout=timeout)
    raw.settimeout(timeout)
    try:
        conn = context.wrap_socket(raw, server_hostname=host)
    except BaseException:
        raw.close()
        raise
    seen = fingerprint_of(conn.getpeercert(binary_form=True) or b"")
    if pin and seen != expected:
        conn.close()
        raise CertificateRefused(f"the gateway's certificate is {seen}, not the pinned one")
    return conn


class LocalTransport:
    """Plain frames on a socket the launcher handed over."""

    def __init__(self, sock: socket.socket):
        self.sock = sock

    def exchange(self, req: dict) -> dict:
        try:
            send_frame(self.sock, req)
            return recv_frame(self.sock)
        except (OSError, ValueError) as exc:
            raise ConnectionLost(str(exc)) from exc

    def close(self) -> None:
        self.sock.close()


class RemoteTransport:
    """Signed requests over pinned TLS. Connects on first use and after a loss."""

    def __init__(self, address: str, fingerprint: str, peer: str, key: bytes, *,
                 timeout: float = 30.0, connector=None, pin: bool = True):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        if not PEER.fullmatch(peer):
            raise ValueError("invalid peer name")
        self.address, self.fingerprint, self.peer = address, normalize_fingerprint(fingerprint), peer
        self.key = Ed25519PrivateKey.from_private_bytes(key)
        self.timeout, self.connector, self.pin = timeout, connector, pin
        self.sock = None
        self.challenge, self.seq = b"", 0

    def _open(self) -> None:
        self.sock = pinned_connect(self.address, self.fingerprint, timeout=self.timeout,
                                   connector=self.connector, pin=self.pin)
        try:
            hello = recv_frame(self.sock)
            self.challenge = base64.b64decode(hello["challenge"], validate=True)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            self.close()
            raise ConnectionLost(f"no challenge from the gateway: {exc}") from exc
        if len(self.challenge) != 32:
            self.close()
            raise ConnectionLost("the gateway's challenge isn't 32 bytes")
        self.seq = 0

    def _gone(self) -> bool:
        """Whether the gateway has closed this idle connection. Asked before a request is sent, so a
        connection that ended in between isn't mistaken for a lost reply. Nothing is due on it, so
        anything but silence ends it."""
        try:
            self.sock.setblocking(False)
            self.sock.recv(1)
            return True
        except (ssl.SSLWantReadError, BlockingIOError):
            return False
        except (OSError, ValueError):
            return True
        finally:
            try:
                self.sock.settimeout(self.timeout)
            except OSError:
                pass

    def exchange(self, req: dict) -> dict:
        if self.sock is not None and self._gone():
            self.close()
        if self.sock is None:
            try:
                self._open()
            except CertificateRefused:
                raise
            except (OSError, ValueError) as exc:  # nothing of the request was sent
                raise NotSent(str(exc)) from exc
        text = json.dumps(req)
        self.seq += 1
        signature = self.key.sign(signed_message(self.challenge, self.seq, self.peer, text.encode()))
        frame = {"req": text, "proof": {"peer": self.peer, "seq": self.seq,
                                        "sig": base64.b64encode(signature).decode()}}
        try:
            send_frame(self.sock, frame)
            return recv_frame(self.sock)
        except (OSError, ValueError) as exc:
            self.close()  # the next request reconnects; this one is not resent
            raise ConnectionLost(str(exc)) from exc

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None


def enroll_exchange(address: str, fingerprint: str, code: str, public_key: bytes, *,
                    timeout: float = 30.0, connector=None, pin: bool = True) -> dict:
    """Redeem an invitation code with this public session key. Returns the gateway's reply."""
    sock = pinned_connect(address, fingerprint, timeout=timeout, connector=connector, pin=pin)
    try:
        recv_frame(sock)  # the connection's challenge; enrolling doesn't sign
        send_frame(sock, {"enroll": {"code": code,
                                     "session_key": base64.b64encode(public_key).decode()}})
        return recv_frame(sock)
    finally:
        sock.close()


_ids = itertools.count(1)


def request_id() -> str:
    """A request ID unique within this process (the envelope's `id`, not an operation ID)."""
    return f"c-{next(_ids)}"
