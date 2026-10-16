"""Key-bound remote sessions: what is signed, and how it's checked.

A remote agent session holds an Ed25519 private key. The launcher
registers the matching public key with the gateway under a peer name.
On connect, the gateway sends a random challenge. Every request is then
sent as {"req": <request JSON, as a string>, "proof": {"peer", "seq",
"sig"}}, where `sig` signs the exact message built by `signed_message`:

    fourth-remote-v1 \\n base64(challenge) \\n seq \\n peer \\n <req bytes>

The request is signed as the exact bytes sent, so the two sides never
have to agree on how JSON is re-encoded (note 49). The challenge ties a
proof to one connection, and `seq` must keep increasing on it, so a
captured request can't be replayed or reordered. Peer names are limited
to [A-Za-z0-9_-], so the fields can't run into each other.
"""

from __future__ import annotations

import base64
import re

PREFIX = b"fourth-remote-v1\n"
PEER_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}")


def signed_message(challenge: bytes, seq: int, peer: str, req: bytes) -> bytes:
    if not PEER_NAME.fullmatch(peer):
        raise ValueError("invalid peer name")
    return b"".join([PREFIX, base64.b64encode(challenge), b"\n", str(seq).encode(), b"\n",
                     peer.encode(), b"\n", req])


def verify_signature(public_key: bytes, message: bytes, signature: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
    except (InvalidSignature, ValueError):
        return False
    return True
