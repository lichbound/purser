"""A lab push service and browser subscriptions, for testing Web Push (D33-C2).

`PushService` is an HTTPS server on localhost standing in for Apple's or
Google's push service: it records what arrives. `Subscriber` is the browser
side of one subscription: its own P-256 key and auth secret, and the code to
decrypt a message (RFC 8291) and check its VAPID signature (RFC 8292). Both
are written here independently of purser/push.py, and never import the broker.

Paths:
    /sub/<id>       201, as a push service accepts a message
    /gone/<id>      410: the subscription no longer exists
    /fail/<id>      503: try again later
    /flaky/<id>     503 while `down` is set, 201 otherwise: an outage that ends
    /redirect/<id>  302 to `redirect_to`
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.server
import json
import os
import ssl
import struct
import threading
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from harness.portal_lab import make_cert


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class PushService:
    def __init__(self, directory: Path, redirect_to: str = ""):
        self.cert, key = make_cert(directory, host="localhost")
        self.log: list[dict] = []
        self.redirect_to = redirect_to
        self.down = False
        service = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length)
                service.log.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()},
                                    "body": body})
                kind = self.path.split("/")[1] if self.path.count("/") >= 2 else ""
                if kind == "redirect":
                    self.send_response(302)
                    self.send_header("Location", service.redirect_to)
                elif kind == "flaky":
                    self.send_response(503 if service.down else 201)
                else:
                    self.send_response({"sub": 201, "gone": 410, "fail": 503}.get(kind, 404))
                self.send_header("Content-Length", "0")
                self.end_headers()

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(self.cert, key)
        self.server.socket = tls.wrap_socket(self.server.socket, server_side=True)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def port(self) -> int:
        return self.server.server_address[1]

    def url(self, kind: str, name: str) -> str:
        return f"https://localhost:{self.port}/{kind}/{name}"

    def to(self, subscriber) -> list[dict]:
        return [e for e in self.log if e["path"] == subscriber.path]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class Subscriber:
    """One browser's subscription: what it gives the portal, and how it reads a message."""

    def __init__(self, service: PushService, kind: str = "sub"):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.auth = os.urandom(16)
        self.name = b64url(os.urandom(6))
        self.endpoint = service.url(kind, self.name)
        self.path = f"/{kind}/{self.name}"

    @property
    def public(self) -> bytes:
        return self.key.public_key().public_bytes(serialization.Encoding.X962,
                                                  serialization.PublicFormat.UncompressedPoint)

    def subscription(self) -> dict:
        return {"endpoint": self.endpoint, "p256dh": b64url(self.public), "auth": b64url(self.auth)}

    def read(self, body: bytes) -> bytes:
        """Decrypt one aes128gcm message (RFC 8291), as the browser does."""
        salt, rs, idlen = body[:16], struct.unpack(">I", body[16:20])[0], body[20]
        sender = body[21:21 + idlen]
        cipher = body[21 + idlen:]
        assert rs >= 18 and len(cipher) <= rs
        shared = self.key.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), sender))

        def hkdf(s, ikm, info, n):
            prk = hmac.new(s, ikm, hashlib.sha256).digest()
            return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()[:n]
        ikm = hkdf(self.auth, shared, b"WebPush: info\x00" + self.public + sender, 32)
        cek = hkdf(salt, ikm, b"Content-Encoding: aes128gcm\x00", 16)
        nonce = hkdf(salt, ikm, b"Content-Encoding: nonce\x00", 12)
        plain = AESGCM(cek).decrypt(nonce, cipher, None)
        plain = plain.rstrip(b"\x00")
        assert plain.endswith(b"\x02"), "not the last record"
        return plain[:-1]

    def notice(self, entry: dict) -> dict:
        return json.loads(self.read(entry["body"]))


def check_vapid(entry: dict, audience: str) -> dict:
    """The VAPID header's claims, after checking its ES256 signature with its own key `k`."""
    header = entry["headers"]["authorization"]
    assert header.startswith("vapid ")
    parts = dict(p.strip().split("=", 1) for p in header[6:].split(","))
    token, k = parts["t"], unb64url(parts["k"])
    head, claims, sig = token.split(".")
    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), k)
    raw = unb64url(sig)
    der = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
    try:
        key.verify(der, f"{head}.{claims}".encode(), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise AssertionError("bad VAPID signature") from None
    assert json.loads(unb64url(head)) == {"typ": "JWT", "alg": "ES256"}
    value = json.loads(unb64url(claims))
    assert value["aud"] == audience
    return {**value, "k": parts["k"]}
