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

from .timing import Timing

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

MAX_FRAME = 1_048_576
SOCKET_TIMEOUT = 15
# Effect replies wait on the outside service. Use Purser's advertised whole-effect
# bound plus client margins; a shorter wait can lose a slow model's answer and
# leave the call uncertain (Matt's third agent run).
PEER = re.compile(r"[A-Za-z0-9_-]{1,64}")
VULNERABILITIES = frozenset({"assumed_features"})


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


class CertificateRefused(ssl.SSLError):
    """The peer's certificate isn't the pinned one, or is out of date: retrying can't help."""


class Unsupported(RuntimeError):
    pass


@dataclass(frozen=True)
class Features:
    object_views: bool = False
    write_idem: bool = False
    requester_budget: bool = False
    send_decision: bool = False
    status_by_idem: bool = False
    command_idem: bool = False
    invite_reissue: bool = False
    approval_status: bool = False
    read_attribution: bool = False
    effect_seconds: bool = False
    lineage_view: bool = False

    @classmethod
    def from_names(cls, names, *, vulnerabilities=()):
        if set(vulnerabilities) - VULNERABILITIES:
            raise ValueError("unknown client vulnerable control")
        if not isinstance(names, list) or any(not isinstance(n, str) for n in names):
            raise ValueError("invalid gateway features")
        if "assumed_features" in vulnerabilities:
            return cls(**dict.fromkeys(cls.__dataclass_fields__, True))
        return cls(**{name: ("requester_pools" if name == "requester_budget" else name) in names
                      for name in cls.__dataclass_fields__})

    def names(self):
        return ["requester_pools" if n == "requester_budget" else n
                for n in self.__dataclass_fields__ if getattr(self, n)]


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
    def negotiate(self) -> Features: ...
    def approval_request(self, handle: str, op: str, args: dict, idem: str | None = None) -> dict: ...
    def approval_status(self, handle: str, approval: str) -> dict: ...
    def invite(self, handle: str, **bounds) -> dict: ...
    def invite_cancel(self, handle: str, invite: str) -> dict: ...
    def invite_reissue(self, handle: str, invite: str) -> dict: ...
    def status(self, handle: str, decision: str | None = None, idem: str | None = None) -> dict: ...


class Operations:
    """Map typed methods to exact wire operations; never retry transport here."""

    def negotiate(self):
        reply = self.call("hello", None, {})
        if reply.get("peer") != self.peer or reply.get("protocol") != 1:
            raise ValueError("gateway hello identity or protocol mismatch")
        features = Features.from_names(reply.get("features", []))
        timing = Timing.hello(reply, features.effect_seconds,
                              getattr(self, "configured_effect_seconds", None))
        self.features, self.timing = features, timing
        return self.features

    def derive(self, handle, **bounds):
        self._views(bounds)
        if "idem" in bounds and not self.features.command_idem:
            raise Unsupported("derive replay is not advertised")
        return self.call("handle.derive", handle, bounds)

    def revoke(self, handle):
        return self.call("handle.revoke", handle, {})

    def describe(self, handle):
        return self.call("handle.describe", handle, {})

    def tree(self, handle):
        if not self.features.lineage_view:
            raise Unsupported("lineage_view is not advertised")
        return self.call("handle.tree", handle, {})

    def effects(self, handle, *, after=None, limit=100):
        if not self.features.lineage_view:
            raise Unsupported("lineage_view is not advertised")
        args = {"limit": limit}
        if after is not None:
            args["after"] = after
        return self.call("effects.list", handle, args)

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

    def approval_request(self, handle, op, args, idem=None):
        request = {"op": op, "args": args}
        if idem is not None:
            if not self.features.approval_status:
                raise Unsupported("approval replay is not advertised")
            request["idem"] = idem
        return self.call("approval.request", handle, request)

    def approval_status(self, handle, approval):
        if not self.features.approval_status:
            raise Unsupported("approval status is not advertised")
        return self.call("approval.status", handle, {"approval": approval})

    def invite(self, handle, **bounds):
        self._views(bounds)
        if "idem" in bounds and not self.features.command_idem:
            raise Unsupported("invitation replay is not advertised")
        return self.call("agent.invite", handle, bounds)

    def invite_reissue(self, handle, invite):
        if not self.features.invite_reissue:
            raise Unsupported("invitation reissue is not advertised")
        return self.call("agent.invite_reissue", handle, {"invite": invite})

    def invite_cancel(self, handle, invite):
        return self.call("agent.invite_cancel", handle, {"invite": invite})

    def status(self, handle, decision=None, idem=None):
        if (decision is None) == (idem is None):
            raise ValueError("exactly one decision or operation ID is required")
        if idem is not None and not self.features.status_by_idem:
            raise Unsupported("status by idem is not advertised")
        return self.call("status.get", handle,
                         {"decision": decision} if decision is not None else {"idem": idem})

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


def pinned_socket(address: str, fingerprint: str, *, connector=None):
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
    raw = connector() if connector is not None else socket.create_connection((host, int(port)), timeout=SOCKET_TIMEOUT)
    raw.settimeout(SOCKET_TIMEOUT)
    try:
        conn = context.wrap_socket(raw, server_hostname=host)
    except BaseException:
        raw.close()
        raise
    seen = hashlib.sha256(conn.getpeercert(binary_form=True)).hexdigest()
    if seen != expected:
        conn.close()
        raise CertificateRefused("certificate does not match the configured pin")
    from cryptography import x509
    certificate = x509.load_der_x509_certificate(conn.getpeercert(binary_form=True))
    now = datetime.now(UTC)
    if hasattr(certificate, "not_valid_before_utc"):  # cryptography 42+
        start, end = certificate.not_valid_before_utc, certificate.not_valid_after_utc
    else:
        start, end = (certificate.not_valid_before.replace(tzinfo=UTC),
                      certificate.not_valid_after.replace(tzinfo=UTC))
    if not start <= now <= end:
        conn.close()
        raise CertificateRefused("certificate is outside its validity period")
    return conn


class WireClient(Operations):
    def __init__(self, address: str, fingerprint: str, peer: str, key: bytes, *, effect_seconds=None, connector=None):
        if not PEER.fullmatch(peer):
            raise ValueError("invalid peer name")
        self.address, self.fingerprint, self.peer = address, fingerprint, peer
        self.key = Ed25519PrivateKey.from_private_bytes(key)
        self.features, self.lock = Features(), threading.Lock()
        self.configured_effect_seconds = effect_seconds
        self.connector = connector
        self.timing = Timing.hello({}, False, effect_seconds)
        self.sock, self.sequence, self.request_number = None, 0, 0

    def close(self):
        if self.sock is not None:
            self.sock.close()
            self.sock = None

    def _open(self):
        self.sock = (pinned_socket(self.address, self.fingerprint, connector=self.connector)
                     if self.connector is not None else pinned_socket(self.address, self.fingerprint))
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
                self.sock.settimeout(self.timing.effect_wait(op) if op in self.timing.bounds else SOCKET_TIMEOUT)
                reply = receive(self.sock)
                # A failed session proof precedes parsing the inner request,
                # so the real server cannot supply its correlation ID.
                if (reply.get("re") is None and reply.get("ok") is False
                        and reply.get("error", {}).get("reason") == "unknown_session"):
                    self.close()
                    raise PurserError("denied", "unknown_session")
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
    def enroll(cls, address: str, fingerprint: str, code: str, *, key_bytes=None, connector=None) -> tuple[WireClient, dict]:
        # A worker may persist its own key before enrollment to survive a lost reply.
        key = (Ed25519PrivateKey.generate() if key_bytes is None else
               Ed25519PrivateKey.from_private_bytes(key_bytes))
        sock = (pinned_socket(address, fingerprint, connector=connector)
                if connector is not None else pinned_socket(address, fingerprint))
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
                     key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()), connector=connector)
        return client, {k: v for k, v in reply.items() if k != "enrolled"}
