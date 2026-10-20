"""Key-bound remote sessions: what is signed, and how it's checked.

A remote agent session holds an Ed25519 private key. The launcher
registers the matching public key with the gateway under a peer name.
On connect, the gateway sends a random challenge. Every request is then
sent as {"req": <request JSON, as a string>, "proof": {"peer", "seq",
"sig"}}, where `sig` signs the exact message built by `signed_message`:

    purser-remote-v1 \\n base64(challenge) \\n seq \\n peer \\n <req bytes>

The request is signed as the exact bytes sent, so the two sides never
have to agree on how JSON is re-encoded (note 49). The challenge ties a
proof to one connection, and `seq` must keep increasing on it, so a
captured request can't be replayed or reordered. Peer names are limited
to [A-Za-z0-9_-], so the fields can't run into each other.
"""

from __future__ import annotations

import base64
import json
import re

PREFIX = b"purser-remote-v1\n"
PEER_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}")


def signed_message(challenge: bytes, seq: int, peer: str, req: bytes) -> bytes:
    if not PEER_NAME.fullmatch(peer):
        raise ValueError("invalid peer name")
    return b"".join([PREFIX, base64.b64encode(challenge), b"\n", str(seq).encode(), b"\n",
                     peer.encode(), b"\n", req])


APPROVAL_PREFIX = b"purser-approval-v1\n"


def approval_message(aid: str, op: str, fingerprint: str, display_sha256: str,
                     approve: bool) -> bytes:
    """What a person's key signs to decide an approval.

    The approval, the operation, the effect's fingerprint, the fingerprint of
    the exact text the person was shown, and the outcome: a JSON array of
    strings, so no field can run into the next, whatever a name contains.
    """
    fields = [aid, op, fingerprint, display_sha256, "approve" if approve else "decline"]
    return APPROVAL_PREFIX + json.dumps(fields, separators=(",", ":")).encode()


PERSON_PREFIX = b"purser-person-v1\n"


def root_message(request: str, fingerprint: str, display_sha256: str, approve: bool) -> bytes:
    """Separate from effect approvals: a signature authorizing new root scope."""
    return b"purser-root-v1\n" + json.dumps(
        [request, fingerprint, display_sha256, "approve" if approve else "decline"],
        separators=(",", ":")).encode()


def account_message(request: str, fingerprint: str, display_sha256: str, approve: bool) -> bytes:
    return b"purser-account-v1\n" + json.dumps(
        [request, fingerprint, display_sha256, "approve" if approve else "decline"],
        separators=(",", ":")).encode()


def person_message(peer: str, nonce: str, action: str, target: str) -> bytes:
    """What a person's key signs to carry out an action on their own devices."""
    return PERSON_PREFIX + json.dumps([peer, nonce, action, target],
                                      separators=(",", ":")).encode()


def verify_signature(public_key: bytes, message: bytes, signature: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
    except (InvalidSignature, ValueError):
        return False
    return True
