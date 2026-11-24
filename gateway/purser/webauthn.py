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


# ---- creating a passkey (D33-C1): what the gateway checks of navigator.credentials.create ----

FLAG_ATTESTED = 0x40


def _cbor(data: bytes, i: int = 0):
    """Decode one CBOR item: just what a COSE EC2 key uses (ints, byte/text strings, maps)."""
    if i >= len(data):
        raise ValueError("truncated")
    major, info = data[i] >> 5, data[i] & 0x1F
    i += 1
    if info < 24:
        n = info
    elif info in (24, 25, 26, 27):
        size = 1 << (info - 24)
        if i + size > len(data):
            raise ValueError("truncated")
        n, i = int.from_bytes(data[i:i + size], "big"), i + size
    else:
        raise ValueError("unsupported")
    if major == 0:
        return n, i
    if major == 1:
        return -1 - n, i
    if major in (2, 3):
        if i + n > len(data):
            raise ValueError("truncated")
        value = data[i:i + n]
        return (value if major == 2 else value.decode()), i + n
    if major == 5:
        out = {}
        for _ in range(n):
            k, i = _cbor(data, i)
            v, i = _cbor(data, i)
            if not isinstance(k, (int, str)) or k in out:
                raise ValueError("bad map")
            out[k] = v
        return out, i
    raise ValueError("unsupported")


def _spki_from_cose(cose: dict) -> bytes:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    if cose.get(1) != 2 or cose.get(3) != -7 or cose.get(-1) != 1:
        raise ValueError("not an ES256 P-256 key")
    x, y = cose.get(-2), cose.get(-3)
    if not (isinstance(x, bytes) and isinstance(y, bytes) and len(x) == len(y) == 32):
        raise ValueError("bad coordinates")
    key = ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"),
                                        ec.SECP256R1()).public_key()
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def check_registration(rp_id: str, origin: str, challenge: bytes, client_data_json: bytes,
                       authenticator_data: bytes, credential_id: bytes, *, check: bool = True):
    """A new passkey's public key (SubjectPublicKeyInfo DER), or a short reason it doesn't hold.

    Checks: clientDataJSON is a "webauthn.create" for our challenge and origin, not
    cross-origin; authenticatorData names our relying party, with the person present
    and verified and a credential attached; that credential is the one the browser
    reported; and its key is ES256 on P-256. No attestation is checked (D33-C1).
    `check=False` (a vulnerable portal only) still reads the key, and checks nothing else.
    """
    try:
        client = json.loads(client_data_json)
    except (ValueError, UnicodeDecodeError):
        return "client data unreadable"
    if check:
        if not isinstance(client, dict) or client.get("type") != "webauthn.create":
            return "not a creation"
        if client.get("challenge") != b64url(challenge):
            return "challenge differs"
        if client.get("origin") != origin:
            return "origin differs"
        if client.get("crossOrigin"):
            return "cross-origin"
    if len(authenticator_data) < 55:
        return "authenticator data too short"
    flags = authenticator_data[32]
    if check:
        if authenticator_data[:32] != hashlib.sha256(rp_id.encode()).digest():
            return "relying party differs"
        if not flags & FLAG_USER_PRESENT:
            return "user not present"
        if not flags & FLAG_USER_VERIFIED:
            return "user not verified"
    if not flags & FLAG_ATTESTED:
        return "no credential attached"
    length = int.from_bytes(authenticator_data[53:55], "big")
    found = authenticator_data[55:55 + length]
    if len(found) != length or (check and found != credential_id):
        return "credential differs"
    try:
        cose, _ = _cbor(authenticator_data, 55 + length)
        if not isinstance(cose, dict):
            return "key unreadable"
        return _spki_from_cose(cose)
    except (ValueError, UnicodeDecodeError):
        return "key unreadable"
