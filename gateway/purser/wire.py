"""Length-prefixed JSON frames, as specified in protocol.md."""

from __future__ import annotations

import json
import socket
import struct

MAX_FRAME = 1 << 20
_HEADER = struct.Struct(">I")


class FrameError(Exception):
    pass


def _no_duplicate_keys(pairs):
    """Reject an object that names the same key twice (note 49).

    Parsers disagree about which duplicate wins, so a frame with duplicates
    could mean one thing to the check and another to whatever acts on it.
    """
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise FrameError(f"duplicate key {key!r}")
        obj[key] = value
    return obj


def loads_strict(text) -> object:
    """Parse JSON with the same rules as a frame: duplicate keys are an error."""
    try:
        return json.loads(text, object_pairs_hook=_no_duplicate_keys)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FrameError("malformed frame") from exc


def encode_frame(obj: dict) -> bytes:
    body = json.dumps(obj, separators=(",", ":")).encode()
    if len(body) > MAX_FRAME:
        raise FrameError("frame too large")
    return _HEADER.pack(len(body)) + body


def send_frame(sock: socket.socket, obj: dict) -> None:
    sock.sendall(encode_frame(obj))


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("connection closed mid-frame" if buf else "connection closed")
        buf += chunk
    return bytes(buf)


def recv_frame(sock: socket.socket) -> dict:
    (length,) = _HEADER.unpack(_recv_exact(sock, _HEADER.size))
    if length > MAX_FRAME:
        raise FrameError("frame too large")
    try:
        obj = json.loads(_recv_exact(sock, length), object_pairs_hook=_no_duplicate_keys)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FrameError("malformed frame") from exc
    if not isinstance(obj, dict):
        raise FrameError("frame is not an object")
    return obj
