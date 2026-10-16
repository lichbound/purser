"""Purser's used operations and a standalone signed TLS client."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import socket
import ssl
import struct
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

MAX_FRAME = 1_048_576
SOCKET_TIMEOUT = 15
PEER = re.compile(r"[A-Za-z0-9_-]{1,64}")


def canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def decode(data: str) -> bytes:
    return base64.b64decode(data, validate=True)


class PurserError(Exception):
    def __init__(self, code: str, reason: str, decision: str | None = None):
        super().__init__(f"{code}: {reason}")
        self.code, self.reason, self.decision = code, reason, decision


class ReplyLost(ConnectionError):
    """The caller cannot infer whether the gateway acted."""


class Unsupported(RuntimeError):
    pass


@dataclass(frozen=True)
class Features:
    object_views: bool = False
    write_idem: bool = False
    requester_budget: bool = False


class PurserClient(Protocol):
    peer: str
    features: Features

    def derive(self, handle: str, **bounds) -> dict: ...
    def revoke(self, handle: str) -> dict: ...
    def describe(self, handle: str) -> dict: ...
    def read(self, handle: str, object: str, version: int | None = None) -> dict: ...
    def write(self, handle: str, object: str, expect_version: int, data: str,
              idem: str | None = None) -> dict: ...
    def mail(self, handle: str, **args) -> dict: ...
    def approval_request(self, handle: str, op: str, args: dict) -> dict: ...
    def invite(self, handle: str, **bounds) -> dict: ...
    def invite_cancel(self, handle: str, invite: str) -> dict: ...
    def status(self, handle: str, decision: str) -> dict: ...


class Operations:
    """Map typed methods to exact wire operations; never retry transport here."""

    def derive(self, handle, **bounds):
        self._views(bounds)
        return self.call("handle.derive", handle, bounds)

    def revoke(self, handle):
        return self.call("handle.revoke", handle, {})

    def describe(self, handle):
        return self.call("handle.describe", handle, {})

    def read(self, handle, object, version=None):
        args = {"object": object}
        if version is not None:
            args["version"] = version
        return self.call("obj.read", handle, args)

    def write(self, handle, object, expect_version, data, idem=None):
        args = {"object": object, "expect_version": expect_version, "data": data}
        if idem is not None:
            if not self.features.write_idem:
                raise Unsupported("obj.write idem is not enabled for this gateway")
            args["idem"] = idem
        return self.call("obj.write", handle, args)

    def mail(self, handle, **args):
        return self.call("mail.send", handle, args)

    def approval_request(self, handle, op, args):
        return self.call("approval.request", handle, {"op": op, "args": args})

    def invite(self, handle, **bounds):
        self._views(bounds)
        return self.call("agent.invite", handle, bounds)

    def invite_cancel(self, handle, invite):
        return self.call("agent.invite_cancel", handle, {"invite": invite})

    def status(self, handle, decision):
        return self.call("status.get", handle, {"decision": decision})

    def _views(self, bounds):
        if ("writes" in bounds or "pins" in bounds) and not self.features.object_views:
            raise Unsupported("object views are not enabled for this gateway")


def receive(sock) -> dict:
    def exact(count):
        chunks = bytearray()
        while len(chunks) < count:
            part = sock.recv(count - len(chunks))
            if not part:
                raise ReplyLost("gateway closed before a complete reply")
            chunks.extend(part)
        return bytes(chunks)

    length, = struct.unpack(">I", exact(4))
    if not 0 < length <= MAX_FRAME:
        raise ValueError("invalid frame length")
    value = json.loads(exact(length))
    if not isinstance(value, dict):
        raise ValueError("frame is not an object")
    return value


def transmit(sock, value: dict) -> None:
    body = canonical(value).encode("utf-8")
    if len(body) > MAX_FRAME:
        raise ValueError("frame exceeds 1 MiB")
    sock.sendall(struct.pack(">I", len(body)) + body)


def pinned_socket(address: str, fingerprint: str):
    """Verify the exact certificate before sending a key, code, or request."""
    expected = fingerprint.replace(":", "").replace(" ", "").lower()
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise ValueError("expected a SHA-256 certificate fingerprint")
    host, port = address.rsplit(":", 1)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    # Exact DER pinning below replaces CA/hostname authentication. This is TOFU-free.
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection((host, int(port)), timeout=SOCKET_TIMEOUT)
    try:
        conn = context.wrap_socket(raw, server_hostname=host)
    except BaseException:
        raw.close()
        raise
    seen = hashlib.sha256(conn.getpeercert(binary_form=True)).hexdigest()
    if seen != expected:
        conn.close()
        raise ssl.SSLError("gateway certificate does not match the configured pin")
    from cryptography import x509
    certificate = x509.load_der_x509_certificate(conn.getpeercert(binary_form=True))
    now = datetime.now(UTC).replace(tzinfo=None)
    if not certificate.not_valid_before <= now <= certificate.not_valid_after:
        conn.close()
        raise ssl.SSLError("gateway certificate is outside its validity period")
    return conn


class WireClient(Operations):
    def __init__(self, address: str, fingerprint: str, peer: str, key: bytes,
                 features: Features = Features()):
        if not PEER.fullmatch(peer):
            raise ValueError("invalid peer name")
        self.address, self.fingerprint, self.peer = address, fingerprint, peer
        self.key = Ed25519PrivateKey.from_private_bytes(key)
        self.features, self.lock = features, threading.Lock()
        self.sock, self.sequence, self.request_number = None, 0, 0

    def close(self):
        if self.sock is not None:
            self.sock.close()
            self.sock = None

    def _open(self):
        self.sock = pinned_socket(self.address, self.fingerprint)
        challenge = receive(self.sock)
        self.challenge = decode(challenge["challenge"])
        if len(self.challenge) != 32:
            self.close()
            raise ValueError("invalid gateway challenge")
        self.sequence = 0

    def call(self, op: str, handle: str, args: dict) -> dict:
        with self.lock:
            try:
                if self.sock is None:
                    self._open()
                self.request_number += 1
                rid = f"bosun-{self.request_number}"
                text = canonical({"v": 1, "id": rid, "op": op, "handle": handle, "args": args})
                self.sequence += 1
                message = (b"purser-remote-v1\n" + base64.b64encode(self.challenge) + b"\n"
                           + str(self.sequence).encode() + b"\n" + self.peer.encode()
                           + b"\n" + text.encode("utf-8"))
                transmit(self.sock, {"req": text, "proof": {"peer": self.peer,
                         "seq": self.sequence, "sig": encode(self.key.sign(message))}})
                reply = receive(self.sock)
                if reply.get("re") != rid or type(reply.get("ok")) is not bool:
                    raise ValueError("mismatched gateway reply")
                if not reply["ok"]:
                    error = reply["error"]
                    raise PurserError(error["code"], error["reason"], error.get("decision"))
                if not isinstance(reply.get("result"), dict):
                    raise ValueError("invalid gateway result")
                return reply["result"]
            except PurserError:
                raise
            except (OSError, ConnectionError, ValueError, KeyError, TypeError) as exc:
                self.close()
                raise ReplyLost("no usable gateway reply; consult the durable command") from exc

    @classmethod
    def enroll(cls, address: str, fingerprint: str, code: str,
               features: Features = Features()) -> tuple[WireClient, dict]:
        key = Ed25519PrivateKey.generate()
        sock = pinned_socket(address, fingerprint)
        try:
            receive(sock)
            public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            transmit(sock, {"enroll": {"code": code, "session_key": encode(public)}})
            reply = receive(sock)
            if "enrolled" not in reply:
                raise PurserError("denied", reply.get("error", {}).get("reason", "enrollment"))
        finally:
            sock.close()
        # The caller is the enrolling worker. Its private key is never returned to the inviter.
        from cryptography.hazmat.primitives.serialization import NoEncryption, PrivateFormat
        client = cls(address, fingerprint, reply["enrolled"],
                     key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()), features)
        return client, {k: v for k, v in reply.items() if k != "enrolled"}
