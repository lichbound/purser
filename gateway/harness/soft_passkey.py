"""A software stand-in for a passkey, for tests: what a browser and its authenticator produce.

The real thing keeps the private key in secure hardware and asks for the
person's fingerprint. This produces the same three artifacts a browser
returns from navigator.credentials.get: clientDataJSON, authenticatorData,
and an ECDSA P-256 signature over authenticatorData || SHA-256(clientDataJSON).
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class SoftPasskey:
    def __init__(self, rp_id: str = "localhost", origin: str = "http://localhost:8790"):
        self.rp_id = rp_id
        self.origin = origin
        self._key = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = b64url(secrets.token_bytes(16))
        self.public_key_spki = self._key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.counter = 0

    def assert_(self, challenge: bytes, *, user_verified: bool = True, user_present: bool = True,
                origin: str | None = None, rp_id: str | None = None,
                kind: str = "webauthn.get") -> dict:
        """Sign a challenge the way a browser would. Keyword overrides make bad assertions."""
        client = {"type": kind, "challenge": b64url(challenge),
                  "origin": origin or self.origin, "crossOrigin": False}
        client_data_json = json.dumps(client, separators=(",", ":")).encode()
        flags = (0x01 if user_present else 0) | (0x04 if user_verified else 0)
        self.counter += 1
        auth = (hashlib.sha256((rp_id or self.rp_id).encode()).digest() + bytes([flags])
                + self.counter.to_bytes(4, "big"))
        sig = self._key.sign(auth + hashlib.sha256(client_data_json).digest(),
                             ec.ECDSA(hashes.SHA256()))
        return {"client_data_json": client_data_json, "authenticator_data": auth,
                "signature": sig}

    def create(self, challenge: bytes, *, user_verified: bool = True, user_present: bool = True,
               origin: str | None = None, rp_id: str | None = None, kind: str = "webauthn.create",
               credential_id: bytes | None = None, attached: bool = True) -> dict:
        """What navigator.credentials.create gives back ("none" attestation): clientDataJSON,
        and authenticatorData with this credential and its COSE key. Overrides make bad ones."""
        client = {"type": kind, "challenge": b64url(challenge),
                  "origin": origin or self.origin, "crossOrigin": False}
        client_data_json = json.dumps(client, separators=(",", ":")).encode()
        flags = (0x01 if user_present else 0) | (0x04 if user_verified else 0) | (0x40 if attached else 0)
        numbers = self._key.public_key().public_numbers()
        cose = (bytes([0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20])
                + numbers.x.to_bytes(32, "big") + bytes([0x22, 0x58, 0x20]) + numbers.y.to_bytes(32, "big"))
        raw_id = credential_id if credential_id is not None else base64.urlsafe_b64decode(
            self.credential_id + "=" * (-len(self.credential_id) % 4))
        auth = (hashlib.sha256((rp_id or self.rp_id).encode()).digest() + bytes([flags])
                + (0).to_bytes(4, "big") + bytes(16) + len(raw_id).to_bytes(2, "big") + raw_id + cose)
        return {"client_data_json": client_data_json, "authenticator_data": auth,
                "credential_id": b64url(raw_id)}

    @staticmethod
    def to_wire(assertion: dict) -> dict:
        return {k: base64.b64encode(v).decode() for k, v in assertion.items()}
