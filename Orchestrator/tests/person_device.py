"""The person's side, for Bosun's signed-setup tests: Purser's standalone device helper and a software passkey.

Bosun itself never imports Purser. These tests stand in for Matt: they pair the
helper (`gateway/device/purser_person.py`, a standalone file) with the service,
sign his own derive root, make the zero-operation invitation, and approve or
decline the coordinator's requests, with a passkey made here.
"""

import base64
import hashlib
import json
import secrets
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

DEVICE = Path(__file__).resolve().parents[2] / "gateway" / "device"
if str(DEVICE) not in sys.path:
    sys.path.insert(0, str(DEVICE))
import purser_person  # noqa: E402  (the standalone helper, not the purser package)


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class Passkey:
    """What a browser and authenticator return for navigator.credentials.get (localhost)."""

    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = b64url(secrets.token_bytes(16))
        self.spki = self.key.public_key().public_bytes(serialization.Encoding.DER,
                                                       serialization.PublicFormat.SubjectPublicKeyInfo)

    def sign(self, challenge_b64url: str) -> dict:
        challenge = base64.urlsafe_b64decode(challenge_b64url + "==")
        client = json.dumps({"type": "webauthn.get", "challenge": b64url(challenge),
                             "origin": purser_person.ORIGIN, "crossOrigin": False},
                            separators=(",", ":")).encode()
        auth = hashlib.sha256(b"localhost").digest() + bytes([0x05]) + (1).to_bytes(4, "big")
        sig = self.key.sign(auth + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return {k: base64.b64encode(v).decode() for k, v in
                (("client_data_json", client), ("authenticator_data", auth), ("signature", sig))}


class Person:
    """Matt on his PC: a paired device helper with a passkey."""

    def __init__(self, service, name="test-person"):
        self.service, self.name = service, name
        self.passkey = Passkey()
        window = service.admin("pair", "open", name)
        self.device = purser_person.Device()
        self.device.post("/enrolled", {"credential_id": self.passkey.credential_id,
                                       "public_key": base64.b64encode(self.passkey.spki).decode()})
        cert = (service.state / "tls" / "cert.pem").read_text()
        self.device.pair(f"127.0.0.1:{service.port}", window["code"], cert, name, timeout=1)

    def decide(self, request, approve=True):
        status, shown = self.device.get("/approval", {"id": request})
        assert status == 200, shown
        _, c = self.device.get("/challenge", {"id": request, "approve": str(approve).lower()})
        _, result = self.device.post("/decide", {"id": request, "approve": approve, **self.passkey.sign(c["challenge"])})
        return result

    def own_root(self, seconds=3600):
        """His own derive-only root, signed by himself, under which he invites (D28-C2)."""
        reply = purser_person.request_client_root(self.device, {"ops": ["derive"], "expires_in": seconds,
                                                                 "budget": 0}, "own-root")
        assert reply["ok"], reply
        assert self.decide(reply["result"]["request"])["ok"]
        grants = self.device.gateway.call("root.mine")["result"]["grants"]
        return next(g["grant"] for g in grants if g["ops"] == ["derive"])

    def invite(self, name="bosun-coordinator", seconds=600):
        """The zero-operation invitation, as `purser_person.py invite-client` prints it."""
        reply = purser_person.invite_client(self.device, self.own_root(), name, seconds, "invite-" + name)
        assert reply["ok"], reply
        return {k: v for k, v in reply["result"].items() if k != "handle"}

    def pending(self):
        return [p["approval"] for p in self.device.get("/pending", {})[1]["pending"]]

    def act(self, action, target=""):
        """A signed action on his own device, as the helper's page does it."""
        status, c = self.device.get("/action", {"action": action, "target": target})
        assert status == 200, c
        return self.device.post("/act", {"nonce": c["nonce"], **self.passkey.sign(c["challenge"])})[1]

    def roots(self):
        return self.device.gateway.call("root.mine")["result"]["grants"]
