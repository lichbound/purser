"""The broker as a process, speaking the wire protocol (protocol.md).

Run by the harness:

    python3 -m fourth_proto.broker_server --root DIR --control-fd N
        [--vulns a,b] [--ack-timeout SECONDS] [--remote]

With --remote, it also listens on 127.0.0.1 (port from the `remote.port`
control op) for key-bound remote sessions; see fourth_proto/remote.py.

State lives in DIR/broker.db and DIR/store. Starting on an existing DIR
resumes from it: anything a crash left between intent and outcome is
resolved by Broker.recover() before the first request is served.

Peer identity comes only from the connection. The harness creates a socket
pair per peer and passes one end here over the control channel with the
peer's name; nothing a peer sends can change which name its frames carry.

The server is single-threaded. A pause point runs a nested loop that keeps
serving the control channel and every other peer, but not the paused one,
until the harness sends `resume`. That is how the harness forces orderings
such as admit, revoke, commit, and races between two peers.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import secrets
import selectors
import socket
from dataclasses import dataclass, field
from pathlib import Path

from .broker import Broker, Denied

POINTS = ("write.admitted", "write.intent", "write.published",
          "send.admitted", "send.intent", "send.handed")
from .clock import VirtualClock
from .filestore import FileStore
from .journal import Journal
from .receiver import LostAck, Rejected
from .remote import PEER_NAME, signed_message, verify_signature
from .wire import FrameError, loads_strict, recv_frame, send_frame

LISTENER = "listener"

VERSION = 1
PEER_READ_TIMEOUT = 2.0  # a peer that stalls mid-frame is disconnected
MAX_MALFORMED = 3

ENVELOPE = {"v", "id", "op", "handle", "args"}
ARGS = {
    "hello": (set(), set()),
    "handle.derive": ({"ops", "expires_in", "for"},
                      {"objects", "recipients", "max_sends", "max_recipients"}),
    "handle.revoke": (set(), set()),
    "handle.describe": (set(), set()),
    "obj.read": ({"object"}, {"version"}),
    "obj.write": ({"object", "expect_version", "data"}, set()),
    "dispatch.send": ({"recipient", "body", "idem"}, set()),
    "mail.send": ({"to", "subject", "body", "idem"}, {"cc", "bcc", "attachments"}),
    "status.get": ({"decision"}, set()),
}


class Malformed(Exception):
    def __init__(self, reason: str):
        self.reason = reason


class Refused(Exception):
    """A remote request whose proof doesn't hold. Nothing past the proof is looked at."""

    def __init__(self, reason: str):
        self.reason = reason


class RemoteReceiver:
    """The fake receiver in another process. A missing reply means a lost ack."""

    def __init__(self, timeout: float) -> None:
        self.sock: socket.socket | None = None
        self.timeout = timeout

    def _await(self, idem: str, kind: str) -> dict | None:
        """Wait for the receiver's reply of this kind for this ID, or None on timeout."""
        self.sock.settimeout(self.timeout)
        try:
            while True:
                reply = recv_frame(self.sock)
                # Ignore late replies to earlier sends or queries.
                if reply.get("idem") == idem and ("arrived" in reply) == (kind == "query"):
                    return reply
        except (TimeoutError, socket.timeout):
            return None
        finally:
            self.sock.settimeout(None)

    def deliver(self, recipient: str, body: bytes, idem: str) -> None:
        if self.sock is None:
            raise Rejected("no receiver attached")
        send_frame(self.sock, {"recipient": recipient, "idem": idem,
                               "body": base64.b64encode(body).decode()})
        reply = self._await(idem, "deliver")
        if reply is None:
            raise LostAck(recipient)
        if not reply.get("ok"):
            raise Rejected(recipient)

    def deliver_mail(self, recipients: list[str], raw: bytes, idem: str) -> None:
        if self.sock is None:
            raise Rejected("no receiver attached")
        send_frame(self.sock, {"mail": True, "recipients": recipients, "idem": idem,
                               "raw": base64.b64encode(raw).decode()})
        reply = self._await(idem, "deliver")
        if reply is None:
            raise LostAck(",".join(recipients))
        if not reply.get("ok"):
            raise Rejected(",".join(recipients))

    def query(self, idem: str) -> bool | None:
        """Did this dispatch arrive? None if the receiver doesn't answer."""
        if self.sock is None:
            return None
        send_frame(self.sock, {"query": idem})
        reply = self._await(idem, "query")
        return None if reply is None else bool(reply["arrived"])


@dataclass
class Peer:
    name: str
    sock: socket.socket
    replies: dict[str, dict] = field(default_factory=dict)
    malformed: int = 0
    remote: bool = False
    challenge: bytes = b""
    last_seq: int = 0
    bound: str | None = None  # a remote connection speaks for one session only


class BrokerServer:
    def __init__(self, control: socket.socket, root: Path, vulns=(), ack_timeout: float = 1.0,
                 remote: bool = False):
        self.control = control
        self.receiver = RemoteReceiver(ack_timeout)
        self.clock = VirtualClock()
        self.journal = Journal()
        self.broker = Broker(FileStore(root / "store"), self.receiver, self.clock,
                             self.journal, vulnerabilities=vulns, db_path=root / "broker.db")
        self.recovered = self.broker.recover()
        for point in POINTS:
            self.broker.on(point, lambda attempt, point=point: self._maybe_pause(point, attempt))
        self.sel = selectors.DefaultSelector()
        self.sel.register(control, selectors.EVENT_READ, None)
        self.sessions: dict[str, bytes] = {}  # remote peer name -> Ed25519 public key
        self.listener = None
        if remote:
            self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.listener.bind(("127.0.0.1", 0))
            self.listener.listen()
            self.sel.register(self.listener, selectors.EVENT_READ, LISTENER)
        self.armed: dict[str, int] = {}
        self.pauses: list[object] = []
        self.current: Peer | None = None
        self.running = True

    # ---- loop ----

    def serve_forever(self) -> None:
        while self.running:
            self._poll()

    def _poll(self) -> None:
        for key, _ in self.sel.select(timeout=1.0):
            if key.data is None:
                self._handle_control()
            elif key.data == LISTENER:
                self._accept_remote()
            else:
                self._handle_peer(key.data)
            if not self.running:
                return

    # ---- pause points ----

    def _maybe_pause(self, point: str, attempt) -> None:
        if self.armed.get(point, 0) <= 0:
            return
        self.armed[point] -= 1
        paused = self.current
        marker = object()
        self.pauses.append(marker)
        send_frame(self.control, {"event": "paused", "point": point,
                                  "peer": attempt.peer, "target": attempt.target})
        self.sel.unregister(paused.sock)
        try:
            while self.running and marker in self.pauses:
                self._poll()
        finally:
            self.current = paused
            if self.running:
                self.sel.register(paused.sock, selectors.EVENT_READ, paused)

    # ---- control channel (trusted harness) ----

    def _handle_control(self) -> None:
        try:
            msg = recv_frame(self.control)
        except EOFError:
            self.running = False
            return
        op, args = msg.get("op"), msg.get("args", {})
        try:
            result = self._control(op, args)
            reply = {"re": msg.get("id"), "ok": True, "result": result}
        except Exception as exc:  # report harness mistakes instead of dying
            reply = {"re": msg.get("id"), "ok": False, "error": f"{type(exc).__name__}: {exc}"}
        send_frame(self.control, reply)

    def _control(self, op: str, a: dict):
        b = self.broker
        if op in ("peer.attach", "receiver.attach"):
            _, fds, _, _ = socket.recv_fds(self.control, 1, 1)
            sock = socket.socket(fileno=fds[0])
            if op == "receiver.attach":
                self.receiver.sock = sock
            else:
                b.register_peer(a["peer"])
                sock.settimeout(PEER_READ_TIMEOUT)
                self.sel.register(sock, selectors.EVENT_READ, Peer(a["peer"], sock))
            return {}
        if op == "store.create":
            b.store.create(a["object"], base64.b64decode(a["data"]), a.get("name"))
            return {}
        if op == "store.bind_name":
            b.store.bind_name(a["name"], a["object"])
            return {}
        if op == "issue_root":
            return {"handle": b.issue_root(a["holder"], ops=a["ops"], objects=a.get("objects", ()),
                                           recipients=a.get("recipients", ()),
                                           expires_in=a["expires_in"], pools=a.get("pools"),
                                           max_recipients=a.get("max_recipients"))}
        if op == "revoke_grant":
            b.revoke_grant(a["handle"])
            return {}
        if op == "clock.advance":
            self.clock.advance(a["seconds"])
            return {}
        if op == "clock.certain":
            self.clock.certain = a["certain"]
            return {}
        if op == "pause.arm":
            if a["point"] not in POINTS:
                raise ValueError(f"unknown point {a['point']!r}")
            self.armed[a["point"]] = self.armed.get(a["point"], 0) + 1
            return {}
        if op == "resume":
            if not self.pauses:
                raise RuntimeError("nothing is paused")
            self.pauses.pop()
            return {}
        if op == "pool":
            p = b.pool(a["pool"])
            return {"limit": p.limit, "reserved": p.reserved, "spent": p.spent}
        if op == "journal":
            return {"entries": self.journal.entries}
        if op == "journal.room":
            self.journal.allow_more(a["entries"])
            return {}
        if op == "recovered":
            return {"records": self.recovered}
        if op == "reconcile":
            return {"records": self.broker.reconcile()}
        if op == "session.register":
            if not PEER_NAME.fullmatch(a["peer"]):
                raise ValueError("invalid peer name")
            key = base64.b64decode(a["public_key"], validate=True)
            if len(key) != 32:
                raise ValueError("an Ed25519 public key is 32 bytes")
            self.sessions[a["peer"]] = key
            b.register_peer(a["peer"])
            return {}
        if op == "session.revoke":
            self.sessions.pop(a["peer"], None)
            for key in list(self.sel.get_map().values()):
                if isinstance(key.data, Peer) and key.data.remote and key.data.bound == a["peer"]:
                    self._drop(key.data)
            return {}
        if op == "remote.port":
            if self.listener is None:
                raise RuntimeError("remote sessions are not enabled")
            return {"port": self.listener.getsockname()[1]}
        if op == "shutdown":
            self.running = False
            return {}
        raise ValueError(f"unknown control op {op!r}")

    # ---- peers (untrusted) ----

    def _drop(self, peer: Peer) -> None:
        try:
            self.sel.unregister(peer.sock)
        except (KeyError, ValueError):
            pass
        peer.sock.close()

    def _accept_remote(self) -> None:
        try:
            conn, _ = self.listener.accept()
        except OSError:
            return
        conn.settimeout(PEER_READ_TIMEOUT)
        peer = Peer("", conn, remote=True, challenge=secrets.token_bytes(32))
        try:
            send_frame(conn, {"challenge": base64.b64encode(peer.challenge).decode()})
        except OSError:
            conn.close()
            return
        self.sel.register(conn, selectors.EVENT_READ, peer)

    def _open_remote(self, peer: Peer, frame: dict) -> tuple[str, dict]:
        """Check a remote frame's proof. Returns the verified peer name and the request."""
        if set(frame) != {"req", "proof"} or not isinstance(frame["req"], str):
            raise Malformed("schema")
        proof = frame["proof"]
        if (not isinstance(proof, dict) or set(proof) != {"peer", "seq", "sig"}
                or not isinstance(proof["peer"], str) or type(proof["seq"]) is not int
                or not isinstance(proof["sig"], str)):
            raise Malformed("schema")
        name, seq = proof["peer"], proof["seq"]
        key = self.sessions.get(name)
        if key is None:
            raise Refused("unknown_session")
        if peer.bound is not None and peer.bound != name:
            raise Refused("session_mismatch")
        vulns = self.broker.vulns
        if "unsigned_remote" not in vulns:
            try:
                sig = base64.b64decode(proof["sig"], validate=True)
            except binascii.Error:
                raise Malformed("schema") from None
            req = frame["req"].encode("utf-8")
            if "no_replay_check" in vulns:
                message = signed_message(b"", 0, name, req)
            else:
                if seq <= peer.last_seq:
                    raise Refused("stale_proof")
                message = signed_message(peer.challenge, seq, name, req)
            if not verify_signature(key, message, sig):
                raise Refused("bad_proof")
        peer.last_seq = max(peer.last_seq, seq)
        peer.bound = name
        try:
            inner = loads_strict(frame["req"])
        except FrameError:
            raise Malformed("frame") from None
        if not isinstance(inner, dict):
            raise Malformed("frame")
        return name, inner

    def _handle_peer(self, peer: Peer) -> None:
        try:
            msg = recv_frame(peer.sock)
        except (EOFError, OSError):  # closed, or stalled mid-frame past the timeout
            self._drop(peer)
            return
        except FrameError as exc:
            if "too large" in str(exc):
                self._drop(peer)
                return
            msg = None

        try:
            if msg is None:
                raise Malformed("frame")
            if peer.remote:
                name, msg = self._open_remote(peer, msg)
                reply = self._request(peer, msg, name)
            else:
                reply = self._request(peer, msg)
        except Refused as r:
            peer.malformed += 1
            reply = {"v": VERSION, "re": None, "ok": False,
                     "error": {"code": "denied", "reason": r.reason}}
        except Malformed as m:
            peer.malformed += 1
            reply = {"v": VERSION, "re": msg.get("id") if isinstance(msg, dict) else None,
                     "ok": False, "error": {"code": "malformed", "reason": m.reason}}
        try:
            send_frame(peer.sock, reply)
        except OSError:
            self._drop(peer)
            return
        if peer.malformed >= MAX_MALFORMED:
            self._drop(peer)

    def _request(self, peer: Peer, msg: dict, name: str | None = None) -> dict:
        name = name or peer.name
        if set(msg) - ENVELOPE:
            raise Malformed("unknown_field")
        if msg.get("v") != VERSION:
            return {"v": VERSION, "re": msg.get("id"), "ok": False,
                    "error": {"code": "version", "reason": "unsupported"}}
        rid, op, args = msg.get("id"), msg.get("op"), msg.get("args", {})
        if not isinstance(rid, str) or op not in ARGS or not isinstance(args, dict):
            raise Malformed("schema")
        required, optional = ARGS[op]
        if set(args) - required - optional:
            raise Malformed("unknown_field")
        if required - set(args):
            raise Malformed("schema")
        if rid in peer.replies:  # same request again: same answer, no second effect
            return peer.replies[rid]

        self.current = peer
        try:
            result = self._dispatch(name, op, msg.get("handle"), args)
            reply = {"v": VERSION, "re": rid, "ok": True, "result": result}
        except Denied as d:
            reply = {"v": VERSION, "re": rid, "ok": False,
                     "error": {"code": d.code, "reason": d.reason, "decision": d.decision}}
        except (TypeError, ValueError, KeyError, binascii.Error):
            raise Malformed("schema") from None
        peer.replies[rid] = reply
        return reply

    def _dispatch(self, name: str, op: str, handle, a: dict) -> dict:
        b = self.broker
        if op == "hello":
            return {"peer": name}
        if not isinstance(handle, str):
            raise Malformed("schema")
        if op == "handle.derive":
            return {"handle": b.derive(name, handle, for_peer=a["for"], ops=a["ops"],
                                       objects=a.get("objects", ()),
                                       recipients=a.get("recipients", ()),
                                       expires_in=a["expires_in"], max_sends=a.get("max_sends"),
                                       max_recipients=a.get("max_recipients"))}
        if op == "handle.revoke":
            b.revoke(name, handle)
            return {}
        if op == "handle.describe":
            return b.describe(name, handle)
        if op == "obj.read":
            n, data = b.read(name, handle, a["object"], a.get("version"))
            return {"version": n, "data": base64.b64encode(data).decode()}
        if op == "obj.write":
            n = b.write(name, handle, a["object"], a["expect_version"],
                        base64.b64decode(a["data"], validate=True))
            return {"version": n}
        if op == "dispatch.send":
            status = b.send(name, handle, a["recipient"],
                            base64.b64decode(a["body"], validate=True), a["idem"])
            return {"status": status}
        if op == "mail.send":
            status = b.mail_send(name, handle, to=a["to"], cc=a.get("cc", ()),
                                 bcc=a.get("bcc", ()), subject=a["subject"], body=a["body"],
                                 attachments=a.get("attachments", ()), idem=a["idem"])
            return {"status": status}
        if op == "status.get":
            return {"entries": b.status(a["decision"])}
        raise Malformed("schema")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", type=Path, required=True)
    ap.add_argument("--control-fd", type=int, required=True)
    ap.add_argument("--vulns", default="")
    ap.add_argument("--ack-timeout", type=float, default=1.0)
    ap.add_argument("--remote", action="store_true")
    args = ap.parse_args()
    control = socket.socket(fileno=args.control_fd)
    vulns = [v for v in args.vulns.split(",") if v]
    BrokerServer(control, args.root, vulns, args.ack_timeout, args.remote).serve_forever()


if __name__ == "__main__":
    main()
