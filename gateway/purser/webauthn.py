"""Checking a passkey (WebAuthn) assertion: a person's decision made on their own device.

The person's device holds an ES256 (ECDSA P-256) passkey in its secure
hardware. To decide an approval, its browser asks for the person's
fingerprint (user verification) and signs over the challenge the gateway
expects: the SHA-256 of the same approval message an Ed25519 key would
sign. This checks, in order:

1. clientDataJSON: type "webauthn.get", our challenge, our origin, not cross-origin.
2. authenticatorData: our relying party (rpIdHash), user present, user verified.
3. The signature over authenticatorData || SHA-256(clientDataJSON), with the
   enrolled public key (SubjectPublicKeyInfo DER, as the browser's
   getPublicKey() returns it).

Returns None if it holds, or a short reason.
"""

from __future__ import annotations

import base64
import hashlib
import json

FLAG_USER_PRESENT = 0x01
FLAG_USER_VERIFIED = 0x04


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def check_assertion(public_key_spki: bytes, rp_id: str, origin: str, challenge: bytes,
                    client_data_json: bytes, authenticator_data: bytes,
                    signature: bytes) -> str | None:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    try:
        client = json.loads(client_data_json)
    except (ValueError, UnicodeDecodeError):
        return "client data unreadable"
    if not isinstance(client, dict) or client.get("type") != "webauthn.get":
        return "not an assertion"
    if client.get("challenge") != b64url(challenge):
        return "challenge differs"
    if client.get("origin") != origin:
        return "origin differs"
    if client.get("crossOrigin"):
        return "cross-origin"

    if len(authenticator_data) < 37:
        return "authenticator data too short"
    if authenticator_data[:32] != hashlib.sha256(rp_id.encode()).digest():
        return "relying party differs"
    flags = authenticator_data[32]
    if not flags & FLAG_USER_PRESENT:
        return "user not present"
    if not flags & FLAG_USER_VERIFIED:
        return "user not verified"

    try:
        key = serialization.load_der_public_key(public_key_spki)
    except ValueError:
        return "enrolled key unreadable"
    if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp256r1":
        return "enrolled key is not P-256"
    signed = authenticator_data + hashlib.sha256(client_data_json).digest()
    try:
        key.verify(signature, signed, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return "bad signature"
    return None
