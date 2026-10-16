"""Length-prefixed JSON frames, as specified in protocol.md."""

from __future__ import annotations

import json
import socket
import struct

MAX_FRAME = 1 << 20
_HEADER = struct.Struct(">I")


class FrameError(Exception):
    pass


def send_frame(sock: socket.socket, obj: dict) -> None:
    body = json.dumps(obj, separators=(",", ":")).encode()
    if len(body) > MAX_FRAME:
        raise FrameError("frame too large")
    sock.sendall(_HEADER.pack(len(body)) + body)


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
        obj = json.loads(_recv_exact(sock, length))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FrameError("malformed frame") from exc
    if not isinstance(obj, dict):
        raise FrameError("frame is not an object")
    return obj
