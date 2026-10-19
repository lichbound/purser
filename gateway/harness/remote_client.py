"""A remote agent session over TCP: signs each request with its session key.

Used for honest remote agents and, by the tests, for attackers that have
a network route to the gateway but not the victim's key. It keeps every
frame it sent in `sent`, so a test can play an eavesdropper that captured
them.
"""

from __future__ import annotations

import base64
import itertools
import json
import socket
import ssl
import sys
from pathlib import Path

# The SDK's own framing and signing (D27): the harness speaks the protocol
# the way a client does, sharing no code with the gateway.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk"))
from purser_client.wire import recv_frame, send_frame, signed_message  # noqa: E402


class RemoteClient:
    def __init__(self, port: int, peer: str, key, timeout: float = 10.0, weak: bool = False,
                 tls_ca=None):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        if tls_ca is not None:
            # Pin the gateway's certificate: anything else is an impostor.
            ctx = ssl.create_default_context(cafile=str(tls_ca))
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            self.sock = ctx.wrap_socket(self.sock, server_hostname="127.0.0.1")
        self.challenge = base64.b64decode(recv_frame(self.sock)["challenge"])
        self.peer = peer
        self.key = key
        self.seq = 0
        # weak: sign without the challenge and sequence, as a client of the
        # `no_replay_check` control would. Only for that control.
        self.weak = weak
        self.sent: list[dict] = []
        self._ids = itertools.count(1)

    def request(self, op: str, handle: str | None = None, rid: str | None = None, **args) -> str:
        """The request JSON, exactly as it will be signed and sent."""
        req = {"v": 1, "id": rid or f"{self.peer}-{next(self._ids)}", "op": op, "args": args}
        if handle is not None:
            req["handle"] = handle
        return json.dumps(req)

    def sign(self, req: str, seq: int | None = None, peer: str | None = None, key=None) -> dict:
        """A frame carrying `req` and a proof. Defaults: the next seq, this session."""
        if seq is None:
            self.seq += 1
            seq = self.seq
        peer = peer or self.peer
        message = (signed_message(b"", 0, peer, req.encode()) if self.weak
                   else signed_message(self.challenge, seq, peer, req.encode()))
        sig = (key or self.key).sign(message)
        return {"req": req, "proof": {"peer": peer, "seq": seq,
                                      "sig": base64.b64encode(sig).decode()}}

    def send(self, frame: dict) -> dict:
        self.sent.append(frame)
        try:
            send_frame(self.sock, frame)
            return recv_frame(self.sock)
        except (EOFError, ConnectionError):
            return {"closed": True}

    def call(self, op: str, handle: str | None = None, **args) -> dict:
        return self.send(self.sign(self.request(op, handle, **args)))

    def close(self) -> None:
        self.sock.close()
