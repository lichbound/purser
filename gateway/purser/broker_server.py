"""The broker as a process, speaking the wire protocol (protocol.md).

Run by the harness:

    python3 -m purser.broker_server --root DIR --control-fd N
        [--vulns a,b] [--ack-timeout SECONDS] [--remote]

With --remote, it also listens on 127.0.0.1 (port from the `remote.port`
control op) for key-bound remote sessions; see purser/remote.py.

State lives in DIR/broker.db and DIR/store. Starting on an existing DIR
resumes from it: anything a crash left between intent and outcome is
resolved by Broker.recover() before the first request is served.

Peer identity comes only from the connection (local peers) or a verified
signature (remote sessions). The harness creates a socket pair per local
peer and passes one end here over the control channel with its name.

Every connection has its own thread, so a slow or stalled peer only holds
up itself. The broker's lock serializes checks and commits; requests
release it at pause points and while waiting for the receiver. A pause
blocks only the paused request's thread until the harness sends `resume`,
which is how tests force orderings such as admit, revoke, commit.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import time
import queue
import re
import secrets
import select
import socket
import ssl
import threading
from dataclasses import dataclass, field
from pathlib import Path

from . import mail
from .broker import ENROLL_SECONDS, FEATURES, INVITE_TTL, Broker, Denied
from .clock import ElapsedClock, VirtualClock
from .http_tool import HttpClient
from .smtp import MAIL_EFFECT_SECONDS, SmtpReceiver, load_config
from .filestore import FileStore
from .journal import Journal
from .receiver import LostAck, Rejected
from .remote import PEER_NAME, signed_message, verify_signature
from .wire import FrameError, encode_frame, loads_strict, recv_frame, send_frame

PAIR_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O or 1/I to misread
PAIR_SECONDS = 300
FIRST_LINK_SECONDS = 900  # `person add`'s portal link: a first key there still waits for the operator (D36(3))
PAIR_ATTEMPTS = 5
CLOCK_SAVE_SECONDS = 2.0


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


LOCAL_ORIGIN = re.compile(r"http://localhost:[0-9]{1,5}")


def _is_p256(spki: bytes) -> bool:
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import load_der_public_key
    try:
        key = load_der_public_key(spki)
    except (ValueError, TypeError):
        return False
    return isinstance(key, ec.EllipticCurvePublicKey) and key.curve.name == "secp256r1"


POINTS = ("write.admitted", "write.intent", "write.published",
          "send.admitted", "send.intent", "send.connected", "send.uploaded", "send.handed")

VERSION = 1
PEER_READ_TIMEOUT = 2.0  # once a frame has started, the rest must arrive within this
MAX_MALFORMED = 3
SWEEP_SECONDS = 0.25  # how often connections that haven't signed in are checked against their deadline
# Replies kept per connection, so a repeated request ID gets its first answer (T2). The
# newest is always kept, whatever its size; older ones go once either bound is passed.
REPLY_COUNT = 64
REPLY_BYTES = 512 * 1024

ENVELOPE = {"v", "id", "op", "handle", "args"}
ARGS = {
    "hello": (set(), set()),
    "handle.derive": ({"ops", "expires_in", "for"},
                      {"objects", "recipients", "max_sends", "max_recipients", "endpoints",
                       "writes", "pins", "idem", "accounts", "max_reads", "operations", "spend"}),
    "op.call": ({"op", "fields", "idem"}, {"origin", "account"}),
    "http.send": ({"method", "url", "idem"}, {"headers", "body", "approval", "account"}),
    "handle.revoke": (set(), set()),
    "handle.describe": (set(), set()),
    "obj.read": ({"object"}, {"version"}),
    "obj.write": ({"object", "expect_version", "data"}, {"approval", "idem"}),
    "obj.create": ({"object", "data", "idem"}, set()),
    "dispatch.send": ({"recipient", "body", "idem"}, {"approval"}),
    "mail.send": ({"to", "subject", "body", "idem"}, {"cc", "bcc", "attachments", "approval", "account"}),
    "approval.request": ({"op", "args"}, {"idem"}),
    "approval.status": ({"approval"}, set()),
    "agent.invite_reissue": ({"invite"}, set()),
    "approval.show": ({"approval"}, set()),
    "approval.decide": ({"approval", "approve", "display_sha256"}, {"signature", "passkey"}),
    "approval.pending": (set(), set()),
    "person.challenge": ({"action"}, {"target"}),
    "person.act": ({"nonce"}, {"signature", "passkey"}),
    "root.request": ({"person", "scope", "idem"}, set()),
    "root.status": ({"request"}, set()),
    "root.pending": (set(), set()),
    "root.show": ({"request"}, set()),
    "root.decide": ({"request", "approve", "display_sha256"}, {"signature", "passkey"}),
    "root.mine": (set(), set()),
    "object.mine": (set(), set()),
    "account.prepare": ({"action", "name", "idem"}, {"params", "credential"}),
    "account.pending": (set(), set()),
    "account.show": ({"request"}, set()),
    "account.status": ({"request"}, set()),
    "account.decide": ({"request", "approve", "display_sha256"}, {"signature", "passkey"}),
    "account.mine": (set(), set()),
    "device.list": (set(), set()),
    "agent.invite": ({"name", "ops", "expires_in"},
                     {"objects", "recipients", "max_sends", "max_recipients", "invite_seconds",
                      "endpoints", "writes", "pins", "idem", "accounts", "max_reads", "operations", "spend"}),
    "agent.invite_cancel": ({"invite"}, set()),
    "status.get": (set(), {"decision", "idem"}),
    "handle.tree": (set(), set()),
    "effects.list": (set(), {"after", "limit"}),
}

# Control ops that touch broker state directly, so they take the broker's lock.
# (Ops that call public broker methods are locked inside the broker.)
STATE_OPS = {"mount.add", "mount.sync", "mount.list", "operation.origin", "store.create", "store.bind_name", "clock.advance", "clock.certain", "clock.read",
             "journal", "journal.room"}


class Malformed(Exception):
    def __init__(self, reason: str):
        self.reason = reason


class Refused(Exception):
    """A remote request whose proof doesn't hold. Nothing past the proof is looked at."""

    def __init__(self, reason: str, code: str = "denied"):
        self.reason = reason
        self.code = code


class RemoteReceiver:
    """The fake receiver in another process.

    One reader thread routes each reply to the request waiting for it, so
    concurrent sends never see each other's acknowledgments. `deliver`
    transmits and returns a waiter; the broker calls the waiter without its
    lock. No reply within the timeout means a lost acknowledgment.
    """

    def __init__(self, timeout: float) -> None:
        self.sock: socket.socket | None = None
        self.timeout = timeout
        self._send_lock = threading.Lock()
        self._waiters: dict[tuple[str, str], queue.Queue] = {}
        self._waiters_lock = threading.Lock()

    def attach(self, sock: socket.socket) -> None:
        self.sock = sock
        threading.Thread(target=self._read_replies, daemon=True).start()

    def _read_replies(self) -> None:
        while True:
            try:
                reply = recv_frame(self.sock)
            except (EOFError, OSError, FrameError):
                return
            kind = "query" if "arrived" in reply else "deliver"
            with self._waiters_lock:
                q = self._waiters.get((kind, reply.get("idem")))
            if q is not None:  # a late reply to an abandoned wait is dropped
                q.put(reply)

    def _start(self, kind: str, idem: str, frame: dict) -> queue.Queue:
        q: queue.Queue = queue.Queue()
        with self._waiters_lock:
            self._waiters[(kind, idem)] = q
        with self._send_lock:
            send_frame(self.sock, frame)
        return q

    def _wait(self, kind: str, idem: str, q: queue.Queue) -> dict | None:
        try:
            return q.get(timeout=self.timeout)
        except queue.Empty:
            return None
        finally:
            with self._waiters_lock:
                self._waiters.pop((kind, idem), None)

    def _deliver(self, frame: dict, idem: str, label: str):
        if self.sock is None:
            raise Rejected("no receiver attached")
        q = self._start("deliver", idem, frame)

        def wait() -> None:
            reply = self._wait("deliver", idem, q)
            if reply is None:
                raise LostAck(label)
            if not reply.get("ok"):
                raise Rejected(label)

        return wait

    def deliver(self, recipient: str, body: bytes, idem: str):
        return self._deliver({"recipient": recipient, "idem": idem,
                              "body": base64.b64encode(body).decode()}, idem, recipient)

    def deliver_mail(self, recipients: list[str], raw: bytes, idem: str):
        return self._deliver({"mail": True, "recipients": recipients, "idem": idem,
                              "raw": base64.b64encode(raw).decode()}, idem, ",".join(recipients))

    def query(self, idem: str) -> bool | None:
        """Did this dispatch arrive? None if the receiver doesn't answer."""
        if self.sock is None:
            return None
        reply = self._wait("query", idem, self._start("query", idem, {"query": idem}))
        return None if reply is None else bool(reply["arrived"])


class AdapterError(Exception):
    pass


class RemoteAdapter:
    """An untrusted tool adapter in its own sandboxed process.

    The broker sends it only what one effect may contain and reads back the
    rendered bytes. It never chooses where anything goes. One render at a
    time; an adapter that misses the deadline is treated as broken.
    """

    def __init__(self, sock: socket.socket, timeout: float) -> None:
        self.sock = sock
        self.timeout = timeout
        self._lock = threading.Lock()
        self.broken = False

    def render(self, req, files, message_id: str, sender: str = mail.FROM) -> bytes:
        # The sender and Message-ID come from the broker: a real provider accepts
        # only its account's own address, and the read-back check expects both.
        job = {"message_id": message_id, "from": sender,
               "message_id_header": mail.message_id_header(message_id, sender),
               # Bcc is the broker's envelope business; the renderer never sees it.
               "request": {"to": list(req.to), "cc": list(req.cc),
                           "subject": req.subject, "body": req.body},
               "attachments": [{"name": f"{oid}-v{v}", "data": base64.b64encode(data).decode()}
                               for oid, v, data in files]}
        with self._lock:
            if self.broken:
                raise AdapterError("adapter is unavailable")
            try:
                self.sock.settimeout(self.timeout)
                send_frame(self.sock, job)
                reply = recv_frame(self.sock)
                return base64.b64decode(reply["raw"], validate=True)
            except (OSError, EOFError, FrameError, KeyError, TypeError, binascii.Error) as exc:
                # A late reply would be read as the next job's answer: stop using it.
                self.broken = True
                raise AdapterError(f"{type(exc).__name__}") from None


@dataclass(eq=False)
class Peer:
    name: str
    sock: socket.socket
    replies: dict[str, bytes] = field(default_factory=dict)  # request ID -> encoded reply, oldest first
    reply_bytes: int = 0
    malformed: int = 0
    opened: float = field(default_factory=time.monotonic)
    remote: bool = False
    challenge: bytes = b""
    last_seq: int = 0
    bound: str | None = None  # a remote connection speaks for one session only
    device: str | None = None  # the person's device whose session key signed, if any

    def keep(self, rid: str, frame: bytes, bounded: bool = True) -> None:
        self.replies[rid] = frame
        self.reply_bytes += len(rid) + len(frame)
        while bounded and len(self.replies) > 1 and (len(self.replies) > REPLY_COUNT
                                                     or self.reply_bytes > REPLY_BYTES):
            oldest = next(iter(self.replies))
            self.reply_bytes -= len(oldest) + len(self.replies.pop(oldest))


def gateway_store(root: Path, vulns=()) -> FileStore:
    """The gateway's store: durable, except under the `no_fsync` control."""
    return FileStore(root / "store", durable="no_fsync" not in vulns)


class BrokerServer:
    def __init__(self, control: socket.socket, root: Path, vulns=(), ack_timeout: float = 1.0,
                 remote: bool = False, tls: ssl.SSLContext | None = None,
                 remote_host: str = "127.0.0.1", remote_port: int = 0,
                 certificate_sha256: str | None = None, real_clock: bool = False,
                 http_timeout: float = 5.0, advertise: tuple[str, ...] = FEATURES,
                 smtp: dict | None = None, locker_backend=None, listener: socket.socket | None = None):
        self.control = control
        self._control_send = threading.Lock()
        # Real mail goes to a mail server; otherwise to the lab's test receiver process.
        deadlines = "no_effect_deadline" not in vulns
        self.receiver = (SmtpReceiver(smtp, deadlines=deadlines) if smtp
                         else RemoteReceiver(ack_timeout))
        # Tests drive a virtual clock; a gateway left running uses real elapsed time.
        self.clock = ElapsedClock() if real_clock else VirtualClock()
        self.journal = Journal()
        self.broker = Broker(gateway_store(root, vulns), self.receiver, self.clock,
                             self.journal, vulnerabilities=vulns, db_path=root / "broker.db",
                             http_client=HttpClient(http_timeout,
                                                    follow_redirects="follow_redirects" in vulns,
                                                    deadlines=deadlines), locker_backend=locker_backend)
        # How long each effect may take, from the request reaching the gateway's
        # handoff to its outcome, for clients sizing their own waits (`hello`).
        # Queueing behind the broker's lock comes on top; clients add a margin.
        self.effect_seconds = {
            "http.send": self.broker.http.effect_seconds,
            "mail.send": (MAIL_EFFECT_SECONDS if any(a.kind == "mail" for a in self.broker.accounts.all())
                          else ack_timeout),
            **({} if smtp else {"dispatch.send": ack_timeout})}
        if smtp:
            with self.broker._tx():
                self.receiver.protect(self.broker.locker, "mail:legacy")
            self.broker.mail_from = smtp["from"]
        self.recovered = self.broker.recover()
        for point in POINTS:
            self.broker.on(point, lambda attempt, point=point: self._maybe_pause(point, attempt))
        self.peers: set[Peer] = set()
        self._peers_lock = threading.Lock()
        # Counted rather than journaled: an unauthenticated caller can't grow the journal.
        self.refused_connections = 0  # over the total limit (D32-C1)
        self.dropped_unsigned = 0  # past the sign-in deadline, or making room for a newer connection
        self.armed: dict[str, int] = {}
        self.pauses: list[threading.Event] = []
        self._pause_lock = threading.Lock()
        self.running = True
        self.tls = tls  # remote connections are TLS when set
        self.certificate_sha256 = certificate_sha256
        # What `hello` lists. Only the list: nothing is switched off. For testing
        # clients against what an older or more limited gateway would advertise.
        self.advertise = tuple(advertise)
        self.pairing: dict | None = None  # one open pairing window at a time
        self.portal_origin: str | None = None  # set by the service when it runs a portal (D33)
        self._pairing_lock = threading.Lock()
        # The service passes its bound port, which only `agent_front.py` takes connections from
        # (D33-C7). Without one, `remote` makes the lab's own listener, accepted in this process.
        self.listener = listener
        if real_clock:
            threading.Thread(target=self._clock_heartbeat, daemon=True).start()
        if remote and listener is None:
            self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.listener.bind((remote_host, remote_port))
            self.listener.listen(64)
            threading.Thread(target=self._accept_loop, daemon=True).start()
        if remote:
            if "unsigned_forever" not in self.broker.vulns:
                threading.Thread(target=self._sweep_unsigned, daemon=True).start()

    # ---- main loop: the control channel ----

    def serve_forever(self) -> None:
        while self.running:
            try:
                msg = recv_frame(self.control)
            except (EOFError, OSError):
                break
            op, args = msg.get("op"), msg.get("args", {})
            try:
                if op in STATE_OPS:
                    with self.broker.lock:
                        result = self._control(op, args)
                else:
                    result = self._control(op, args)
                reply = {"re": msg.get("id"), "ok": True, "result": result}
            except Exception as exc:  # report harness mistakes instead of dying
                reply = {"re": msg.get("id"), "ok": False, "error": f"{type(exc).__name__}: {exc}"}
            self._send_control(reply)
        self._shutdown()

    def _send_control(self, obj: dict) -> None:
        with self._control_send:
            send_frame(self.control, obj)

    def _shutdown(self) -> None:
        self.running = False
        with self._pause_lock:
            for ev in self.pauses:
                ev.set()
        if self.listener is not None:
            self.listener.close()
        with self._peers_lock:
            peers = list(self.peers)
        for peer in peers:
            self._close(peer)

    # ---- pause points ----

    def _maybe_pause(self, point: str, attempt) -> None:
        with self._pause_lock:
            if self.armed.get(point, 0) <= 0:
                return
            self.armed[point] -= 1
            ev = threading.Event()
            self.pauses.append(ev)
        self._send_control({"event": "paused", "point": point,
                            "peer": attempt.peer, "target": attempt.target})
        ev.wait()

    # ---- control channel (trusted harness) ----

    def _control(self, op: str, a: dict):
        b = self.broker
        if op in ("peer.attach", "receiver.attach"):
            _, fds, _, _ = socket.recv_fds(self.control, 1, 1)
            sock = socket.socket(fileno=fds[0])
            if op == "receiver.attach":
                self.receiver.attach(sock)
            else:
                b.register_peer(a["peer"])
                self._start_peer(Peer(a["peer"], sock))
            return {}
        if op == "adapter.attach":
            _, fds, _, _ = socket.recv_fds(self.control, 1, 1)
            b.adapters[a["tool"]] = RemoteAdapter(socket.socket(fileno=fds[0]),
                                                  float(a.get("timeout", 2.0)))
            return {}
        if op == "human.revoke":
            voided = b.revoke_human_key(a["peer"])
            self._close_where(lambda p: p.bound == a["peer"] and p.device is not None)
            return {"voided": voided}
        if op == "human.register":
            key = base64.b64decode(a["public_key"], validate=True)
            if len(key) != 32:
                raise ValueError("an Ed25519 public key is 32 bytes")
            b.register_human(a["peer"], key)
            return {}
        if op == "store.create":
            b.create_object(a["object"], base64.b64decode(a["data"]), a.get("name"), a.get("owner"))
            return {}
        if op == "object.assign_owners":
            return b.assign_owners(a["owner"], a.get("objects"))
        if op == "store.bind_name":
            b.store.bind_name(a["name"], a["object"])
            return {}
        if op == "issue_root":
            return {"handle": b.issue_root(a["holder"], ops=a["ops"], objects=a.get("objects", ()),
                                           recipients=a.get("recipients", ()),
                                           expires_in=a["expires_in"], pools=a.get("pools"),
                                           max_recipients=a.get("max_recipients"),
                                           endpoints=a.get("endpoints", ()),
                                           writes=a.get("writes"), pins=a.get("pins"), accounts=a.get("accounts", ()),
                                           max_reads=a.get("max_reads"), operations=a.get("operations", ()),
                                           spend=a.get("spend"))}
        if op == "mount.add":  # D32-C3: map a real directory; its files become documents
            return b.mounts.add(a["name"], a["path"], a["owner"])
        if op == "mount.sync":
            return b.mounts.sync(a["name"])
        if op == "mount.list":
            return {"mounts": b.mounts.views()}
        if op == "operation.origin":  # lab only: let a typed operation reach a test service (D32-C2)
            if a["name"] not in b.operation_origins:
                raise ValueError("unknown operation")
            b.operation_origins[a["name"]].add(a["origin"])
            return {}
        if op == "http.credential":
            b.set_http_credential(a["origin"], a["header"], a["value"],
                                  bool(a.get("idempotent", False)), a.get("window"))
            return {}
        if op == "revoke_grant":
            b.revoke_grant(a["handle"])
            return {}
        if op == "clock.advance":
            self.clock.advance(a["seconds"])
            return {}
        if op == "clock.certain":
            self.clock.certain = a["certain"]
            return {}
        if op == "clock.read":
            return {"now": self.clock.now(), "measured": self.clock.measured(),
                    "certain": self.clock.certain}
        if op == "pause.arm":
            if a["point"] not in POINTS:
                raise ValueError(f"unknown point {a['point']!r}")
            with self._pause_lock:
                self.armed[a["point"]] = self.armed.get(a["point"], 0) + 1
            return {}
        if op == "resume":
            with self._pause_lock:
                if not self.pauses:
                    raise RuntimeError("nothing is paused")
                self.pauses.pop().set()
            return {}
        if op == "pool":
            p = b.pool(a["pool"])
            return {"limit": p.limit, "reserved": p.reserved, "spent": p.spent}
        if op == "journal":
            return {"entries": list(self.journal.entries)}
        if op == "journal.room":
            self.journal.allow_more(a["entries"])
            return {}
        if op == "recovered":
            return {"records": self.recovered}
        if op == "reconcile":
            return {"records": b.reconcile()}
        if op == "session.register":
            if not PEER_NAME.fullmatch(a["peer"]):
                raise ValueError("invalid peer name")
            key = base64.b64decode(a["public_key"], validate=True)
            if len(key) != 32:
                raise ValueError("an Ed25519 public key is 32 bytes")
            b.register_session(a["peer"], key)
            return {}
        if op == "session.revoke":
            b.revoke_session(a["peer"])
            self.close_session(a["peer"])
            return {}
        if op == "pair.open":
            if not PEER_NAME.fullmatch(a["peer"]):
                raise ValueError("invalid peer name")
            # A person's first key opens at once; after that, this is recovery (D20).
            state = b.begin_enrollment(a["peer"])
            if "authority" not in state:
                return state
            return {**state, **self._open_pairing(a["peer"], state["authority"],
                                                  a.get("seconds", PAIR_SECONDS))}
        if op == "remote.port":
            if self.listener is None:
                raise RuntimeError("remote sessions are not enabled")
            return {"port": self.listener.getsockname()[1]}
        if op == "shutdown":
            self.running = False
            return {}
        raise ValueError(f"unknown control op {op!r}")

    # ---- peers (untrusted), one thread each ----

    def _start_peer(self, peer: Peer) -> None:
        with self._peers_lock:
            self.peers.add(peer)
        threading.Thread(target=self._serve_peer, args=(peer,), daemon=True).start()

    def _close(self, peer: Peer) -> None:
        with self._peers_lock:
            self.peers.discard(peer)
        try:
            peer.sock.shutdown(socket.SHUT_RDWR)  # wakes the peer's thread if it's waiting
        except OSError:
            pass
        peer.sock.close()

    def _admit(self, conn: socket.socket) -> tuple[Peer | None, Peer | None]:
        """Take a new connection, and say which one makes room for it, if any.

        At the total (D32-C1), the connection open longest without signing in is
        dropped: strangers can fill the gateway, but they can't keep an agent out,
        which signs in within moments. With every connection signed in, the new
        one is refused.
        """
        try:
            conn.settimeout(PEER_READ_TIMEOUT)
            if self.tls is not None:  # the handshake itself comes later, on the connection's thread
                conn = self.tls.wrap_socket(conn, server_side=True, do_handshake_on_connect=False)
        except (OSError, ValueError):  # gone already
            conn.close()
            return None, None
        peer, oldest = Peer("", conn, remote=True, challenge=secrets.token_bytes(32)), None
        vulns = self.broker.vulns
        with self._peers_lock:
            if (len(self.peers) >= self.broker.limits["connections"]
                    and "unlimited_connections" not in vulns):
                oldest = min((p for p in self.peers if p.remote and p.bound is None),
                             key=lambda p: p.opened, default=None)
                if oldest is None or "unsigned_keep_slots" in vulns:
                    self.refused_connections += 1
                    return None, peer
                self.peers.discard(oldest)
                self.dropped_unsigned += 1
            self.peers.add(peer)
        return peer, oldest

    def _accept_loop(self) -> None:
        while self.running:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            self._take(conn)

    def _take(self, conn: socket.socket) -> bool:
        """Serve a new remote connection, or refuse it."""
        peer, drop = self._admit(conn)
        if drop is not None:
            self._close(drop)
        if peer is not None:
            # The lab's TLS handshake happens on its own thread, so a slow client can't hold up accepts.
            threading.Thread(target=self._open_remote_connection, args=(peer,), daemon=True).start()
        return peer is not None

    def connect(self, named: str | None = None) -> socket.socket | None:
        """A remote connection for the agents' listener in its sandbox: its other end, or None if refused.

        It is any stranger's connection until a request on it is signed. `named` is set only by
        the build that believes the listener about who is calling.
        """
        ours, theirs = socket.socketpair()
        if named is not None:
            self._start_peer(Peer(named, ours))
        elif not self._take(ours):
            theirs.close()
            return None
        return theirs

    def _open_remote_connection(self, peer: Peer) -> None:
        try:
            if self.tls is not None:
                peer.sock.do_handshake()
            send_frame(peer.sock, {"challenge": base64.b64encode(peer.challenge).decode()})
        except (OSError, ValueError, AttributeError):  # the last two: closed here meanwhile
            self._close(peer)
            return
        self._serve_peer(peer)

    def _sweep_unsigned(self) -> None:
        """Close remote connections that haven't signed in by the deadline, wherever they are:
        in the handshake, silent after it, or sending a frame a byte at a time."""
        while self.running:
            time.sleep(SWEEP_SECONDS)
            before = time.monotonic() - self.broker.limits["sign_in_seconds"]
            with self._peers_lock:
                late = [p for p in self.peers if p.remote and p.bound is None and p.opened < before]
                self.peers.difference_update(late)
                self.dropped_unsigned += len(late)
            for peer in late:
                self._close(peer)

    def _serve_peer(self, peer: Peer) -> None:
        try:
            while self.running and self._handle_peer(peer):
                pass
        finally:
            self._close(peer)

    def _next_frame(self, peer: Peer):
        """Wait as long as needed for a frame to start; then it must arrive promptly."""
        sock = peer.sock
        # TLS sockets can't peek, so wait for readability instead. Data a TLS
        # socket has already decrypted counts as ready.
        if not (isinstance(sock, ssl.SSLSocket) and sock.pending()):
            try:
                select.select([sock], [], [])
            except (ValueError, OSError):
                raise EOFError from None
        sock.settimeout(PEER_READ_TIMEOUT)
        return recv_frame(sock)

    def _clock_heartbeat(self) -> None:
        """Persist the real clock every few seconds, so a restart loses almost nothing."""
        while self.running:
            time.sleep(CLOCK_SAVE_SECONDS)
            self.broker.save_clock()

    def _open_pairing(self, person: str, authority: dict | None, seconds=PAIR_SECONDS,
                      portal_only: bool = False) -> dict:
        """One pairing window at a time; a new one replaces the old code.

        The operator's windows last at most PAIR_SECONDS, or FIRST_LINK_SECONDS for a
        `portal_only` link; one a person's own device
        opened, at most ENROLL_SECONDS (D33-C1), since what it adds still waits for
        that person's confirmation. `portal_only` (`person add`, D35(3)): only the
        portal's enroll page may use the code, where a first key waits for the
        operator's yes; the helper's pairing frame can't."""
        longest = (ENROLL_SECONDS if authority and "device" in authority else
                   FIRST_LINK_SECONDS if portal_only else PAIR_SECONDS)
        seconds = min(float(seconds), longest)  # shorter, never longer
        code = "".join(secrets.choice(PAIR_ALPHABET) for _ in range(10))
        with self._pairing_lock:
            self.pairing = {"peer": person, "code_sha256": _sha256(code.encode()),
                            "expires": time.monotonic() + seconds,
                            "attempts": PAIR_ATTEMPTS, "authority": authority,
                            "portal_only": portal_only}
        return {"code": f"{code[:5]}-{code[5:]}", "expires_in": seconds,
                "certificate_sha256": self.certificate_sha256, "portal": self.portal_origin}

    def take_pairing(self, code, portal: bool = False) -> dict:
        """Use up the open window's code: its person and authority, or Refused.

        Callers check everything else first, so a malformed request can't burn the code.
        `portal`: the caller is the portal's enroll page (a portal-only window's one user).
        """
        if not isinstance(code, str):
            raise Refused("wrong_code")
        with self._pairing_lock:
            window = self.pairing
            if window is None or time.monotonic() > window["expires"]:
                self.pairing = None
                raise Refused("no_pairing_window")
            given = _sha256(code.replace("-", "").upper().encode())
            if window.get("portal_only") and not portal:  # counted as a wrong code
                given = b""
            if not hmac.compare_digest(given, window["code_sha256"]):
                window["attempts"] -= 1
                if window["attempts"] <= 0:
                    self.pairing = None  # too many wrong codes: the window closes
                raise Refused("wrong_code")
            if "enroll_code_reuse" not in self.broker.vulns:
                self.pairing = None  # a code works once
        return window

    def _close_where(self, match) -> None:
        with self._peers_lock:
            doomed = [p for p in self.peers if p.remote and match(p)]
        for peer in doomed:
            self._close(peer)

    def close_session(self, name: str) -> None:
        """Close an agent's open connections, once its session is gone."""
        self._close_where(lambda p: p.bound == name and p.device is None)

    def _enroll(self, frame: dict) -> dict:
        """A remote agent redeems its invitation with its own session key."""
        e = frame.get("enroll")
        if (set(frame) != {"enroll"} or not isinstance(e, dict)
                or set(e) != {"code", "session_key"}
                or not all(isinstance(e[k], str) for k in e)):
            raise Malformed("schema")
        try:
            key = base64.b64decode(e["session_key"], validate=True)
        except binascii.Error:
            raise Malformed("schema") from None
        if len(key) != 32:
            raise Malformed("schema")
        try:
            result = self.broker.redeem_invite(e["code"], key)
        except Denied as d:
            raise Refused(d.reason) from None
        return {"enrolled": result.pop("peer"), **result}

    def _pair(self, frame: dict) -> dict:
        """A device enrolls with a one-time code: its session key and its passkey."""
        p = frame.get("pair")
        fields = {"code", "session_key", "credential_id", "public_key", "rp_id", "origin"}
        if set(frame) != {"pair"} or not isinstance(p, dict) or set(p) != fields:
            raise Malformed("schema")
        if not all(isinstance(p[k], str) for k in fields):
            raise Malformed("schema")
        # Everything is checked before the code, so a malformed frame can't burn it.
        if p["rp_id"] != "localhost" or not LOCAL_ORIGIN.fullmatch(p["origin"]):
            raise Malformed("schema")
        try:
            session_key = base64.b64decode(p["session_key"], validate=True)
            spki = base64.b64decode(p["public_key"], validate=True)
        except binascii.Error:
            raise Malformed("schema") from None
        if len(session_key) != 32 or not _is_p256(spki) or not 0 < len(p["credential_id"]) <= 512:
            raise Malformed("schema")
        window = self.take_pairing(p["code"])
        person = window["peer"]
        try:
            device = self.broker.register_human_passkey(
                person, spki, p["credential_id"], p["rp_id"], p["origin"], session_key,
                window["authority"])
        except Denied as d:  # e.g. the recovery was cancelled while the window was open
            raise Refused(d.reason) from None
        status = self.broker.device_status(device)
        if status["status"] != "active":  # waits for the person's confirmation (D33-C1)
            return {"paired": person, "device": device, "status": status["status"],
                    "fingerprint": status["fingerprint"], "handles": []}
        return {"paired": person, "device": device, "status": "active",
                "fingerprint": status["fingerprint"], "handles": self.broker.root_handles(person)}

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
        if not PEER_NAME.fullmatch(name):
            raise Refused("unknown_session")
        keys = self.broker.session_keys(name)
        if not keys:
            raise Refused("unknown_session")
        if peer.bound is not None and peer.bound != name:
            raise Refused("session_mismatch")
        vulns = self.broker.vulns
        device = keys[0][0]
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
            # Each of the person's paired devices has its own session key.
            device = next((d for d, key in keys if verify_signature(key, message, sig)), False)
            if device is False:
                raise Refused("bad_proof")
        if peer.bound is not None and peer.device != device:
            raise Refused("session_mismatch")  # one device per connection
        if peer.bound is None:
            with self._peers_lock:  # one step with the check, so a sweep can't close a signed-in peer
                if peer not in self.peers:
                    raise EOFError("closed before it signed in")
                mine = sum(1 for p in self.peers if p.bound == name)
                over = (mine >= self.broker.limits["connections_per_peer"]  # D32-C1
                        and "unlimited_connections" not in self.broker.vulns)
                if not over:
                    peer.bound, peer.device = name, device
            if over:
                with self.broker.lock, self.broker._tx():
                    self.broker.journal.record("deny", code="unavailable", reason="too_many_connections",
                                               peer=name, op="connect")
                raise Refused("too_many_connections", "unavailable")
        peer.last_seq = max(peer.last_seq, seq)
        try:
            inner = loads_strict(frame["req"])
        except FrameError:
            raise Malformed("frame") from None
        if not isinstance(inner, dict):
            raise Malformed("frame")
        return name, inner

    def _handle_peer(self, peer: Peer) -> bool:
        """Handle one frame. Returns False when the connection should end."""
        try:
            msg = self._next_frame(peer)
        except (EOFError, OSError):  # closed, or stalled mid-frame past the timeout
            return False
        except FrameError as exc:
            if "too large" in str(exc):
                return False
            msg = None

        try:
            if msg is None:
                raise Malformed("frame")
            if peer.remote and isinstance(msg, dict) and "pair" in msg:
                reply = self._pair(msg)
            elif peer.remote and isinstance(msg, dict) and "enroll" in msg:
                reply = self._enroll(msg)
            elif peer.remote:
                name, msg = self._open_remote(peer, msg)
                reply = self._request(peer, msg, name)
            else:
                reply = self._request(peer, msg)
        except Refused as r:
            peer.malformed += 1
            reply = {"v": VERSION, "re": None, "ok": False,
                     "error": {"code": r.code, "reason": r.reason}}
        except Malformed as m:
            peer.malformed += 1
            reply = {"v": VERSION, "re": msg.get("id") if isinstance(msg, dict) else None,
                     "ok": False, "error": {"code": "malformed", "reason": m.reason}}
        except EOFError:
            return False
        try:
            peer.sock.sendall(reply if isinstance(reply, bytes) else encode_frame(reply))
        except OSError:
            return False
        return peer.malformed < MAX_MALFORMED

    def _request(self, peer: Peer, msg: dict, name: str | None = None) -> dict | bytes:
        """The reply: encoded, as it's kept for a repeat, or a refusal of the envelope itself."""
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

        try:
            result = self._dispatch(peer, name, op, msg.get("handle"), args)
            reply = {"v": VERSION, "re": rid, "ok": True, "result": result}
        except Denied as d:
            reply = {"v": VERSION, "re": rid, "ok": False,
                     "error": {"code": d.code, "reason": d.reason, "decision": d.decision}}
        except (TypeError, ValueError, KeyError, binascii.Error):
            raise Malformed("schema") from None
        frame = encode_frame(reply)
        peer.keep(rid, frame, bounded="keep_all_replies" not in self.broker.vulns)
        return frame

    def _person_act(self, peer: Peer, name: str, a: dict) -> dict:
        signature, passkey = _person_proof(a)
        result = self.broker.person_act(name, a["nonce"], signature, passkey)
        action, target = result["action"], result["target"]
        if action == "pair":
            # The person's own device allowed it: no waiting (D20).
            return {**result, **self._open_pairing(name, result.pop("authority"), ENROLL_SECONDS)}
        if action == "invite_agent":  # the agent pins this certificate when it enrolls (step 56)
            result["invitation"]["certificate_sha256"] = self.certificate_sha256
        if action == "remove_agent":
            self.close_session(target)
        if action in ("revoke_device", "replace_key"):
            gone = target if action == "revoke_device" else result["device"]
            self._close_where(lambda p: p.device == gone and p is not peer)
            if gone == peer.device:
                peer.malformed = MAX_MALFORMED  # this reply is the connection's last
        if action == "cancel_recovery":
            with self._pairing_lock:
                if self.pairing and self.pairing["authority"] == {"recovery": target}:
                    self.pairing = None
        return result

    def _dispatch(self, peer: Peer, name: str, op: str, handle, a: dict) -> dict:
        b = self.broker
        if op == "hello":
            reply = {"peer": name, "protocol": VERSION, "features": list(self.advertise)}
            if "effect_seconds" in self.advertise:
                reply["effect_seconds"] = self.effect_seconds
            return reply
        if op == "device.list":
            return b.device_list(name, peer.device)
        if op == "person.challenge":
            return b.person_challenge(name, a["action"], a.get("target", ""))
        if op == "person.act":
            return self._person_act(peer, name, a)
        if op.startswith("account."):
            changes = b.account_changes
            if op == "account.prepare":
                return changes.prepare_person(name, a["action"], a["name"], a.get("params", {}),
                                              a.get("credential"), a["idem"])
            if op == "account.pending":
                return changes.pending(name)
            if op == "account.show":
                return changes.show(name, a["request"])
            if op == "account.status":
                return changes.status(name, a["request"])
            if op == "account.mine":
                return changes.mine(name)
            signature, passkey = _person_proof(a)
            return changes.decide(name, a["request"], a["approve"], a["display_sha256"], signature, passkey)
        if op == "object.mine":
            return b.objects_mine(name)
        if op.startswith("root."):
            requests = b.root_requests
            if op == "root.request":
                return requests.request(name, a["person"], a["scope"], a["idem"])
            if op == "root.status":
                return requests.status(name, a["request"])
            if op == "root.pending":
                return requests.pending(name)
            if op == "root.show":
                return requests.show(name, a["request"])
            if op == "root.mine":
                return requests.mine(name)
            signature, passkey = _person_proof(a)
            return requests.decide(name, a["request"], a["approve"], a["display_sha256"], signature, passkey)
        if not isinstance(handle, str):
            raise Malformed("schema")
        if op == "handle.derive":
            return {"handle": b.derive(name, handle, for_peer=a["for"], ops=a["ops"],
                                       objects=a.get("objects", ()),
                                       recipients=a.get("recipients", ()),
                                       expires_in=a["expires_in"], max_sends=a.get("max_sends"),
                                       max_recipients=a.get("max_recipients"),
                                       endpoints=a.get("endpoints", ()), writes=a.get("writes"),
                                       pins=a.get("pins"), idem=a.get("idem"), accounts=a.get("accounts"),
                                       max_reads=a.get("max_reads"), operations=a.get("operations"),
                                       spend=a.get("spend"))}
        if op == "op.call":
            result = b.call(name, handle, op=a["op"], fields=a["fields"], idem=a["idem"],
                            origin=a.get("origin"), account=a.get("account"))
            return result
        if op == "handle.revoke":
            b.revoke(name, handle)
            return {}
        if op == "agent.invite":
            invitation = b.invite(name, handle, name=a["name"], ops=a["ops"],
                                  objects=a.get("objects", ()), recipients=a.get("recipients", ()),
                                  expires_in=a["expires_in"], max_sends=a.get("max_sends"),
                                  max_recipients=a.get("max_recipients"),
                                  invite_seconds=a.get("invite_seconds", INVITE_TTL),
                                  endpoints=a.get("endpoints", ()), writes=a.get("writes"),
                                  pins=a.get("pins"), idem=a.get("idem"), accounts=a.get("accounts"),
                                  max_reads=a.get("max_reads"), operations=a.get("operations"),
                                  spend=a.get("spend"))
            # The agent pins this certificate when it enrolls: give both to the launcher.
            return {**invitation, "certificate_sha256": self.certificate_sha256}
        if op == "agent.invite_cancel":
            return b.invite_cancel(name, handle, a["invite"])
        if op == "agent.invite_reissue":
            return {**b.invite_reissue(name, handle, a["invite"]),
                    "certificate_sha256": self.certificate_sha256}
        if op == "approval.status":
            return b.approval_status(name, handle, a["approval"])
        if op == "handle.describe":
            return b.describe(name, handle)
        if op == "handle.tree":
            return b.tree(name, handle)
        if op == "effects.list":
            return b.effects(name, handle, a.get("after"), a.get("limit", 100))
        if op == "obj.read":
            r = b.read_attributed(name, handle, a["object"], a.get("version"))
            return {**r, "data": base64.b64encode(r["data"]).decode()}
        if op == "obj.write":
            n = b.write(name, handle, a["object"], a["expect_version"],
                        base64.b64decode(a["data"], validate=True), approval=a.get("approval"),
                        idem=a.get("idem"))
            return {"version": n, "decision": b.version_decision(a["object"], n)}
        if op == "obj.create":
            n = b.create(name, handle, a["object"], base64.b64decode(a["data"], validate=True), a["idem"])
            return {"version": n, "decision": b.version_decision(a["object"], n)}
        if op == "dispatch.send":
            status = b.send(name, handle, a["recipient"],
                            base64.b64decode(a["body"], validate=True), a["idem"],
                            approval=a.get("approval"))
            return {"status": status, "decision": b.decision_for(handle, a["idem"])}
        if op == "mail.send":
            status = b.mail_send(name, handle, to=a["to"], cc=a.get("cc", ()),
                                 bcc=a.get("bcc", ()), subject=a["subject"], body=a["body"],
                                 attachments=a.get("attachments", ()), idem=a["idem"],
                                 approval=a.get("approval"), account=a.get("account"))
            return {"status": status, "decision": b.decision_for(handle, a["idem"])}
        if op == "http.send":
            return b.http_send(name, handle, method=a["method"], url=a["url"],
                               headers=a.get("headers", {}),
                               body=base64.b64decode(a.get("body", ""), validate=True),
                               idem=a["idem"], approval=a.get("approval"), account=a.get("account"))
        if op == "approval.request":
            effect, args = a["op"], a["args"]
            if not isinstance(args, dict):
                raise Malformed("schema")
            # Bytes travel as base64 on the wire, as they do for the effects themselves.
            field = {"dispatch.send": "body", "obj.write": "data", "http.send": "body"}.get(effect)
            if field and field in args:
                args = {**args, field: base64.b64decode(args[field], validate=True)}
            return b.approval_request(name, handle, effect, args, idem=a.get("idem"))
        if op == "approval.show":
            return b.approval_show(name, handle, a["approval"])
        if op == "approval.decide":
            signature, passkey = _person_proof(a)
            return b.approval_decide(name, handle, a["approval"], a["approve"], signature,
                                     a["display_sha256"], passkey)
        if op == "approval.pending":
            return {"pending": b.approval_pending(name, handle)}
        if op == "status.get":
            if len(set(a) & {"decision", "idem"}) != 1:
                raise Malformed("schema")
            return {"entries": b.status_for(name, handle, a.get("decision"), a.get("idem"))}
        raise Malformed("schema")


def parse_advertise(text: str) -> tuple[str, ...]:
    if text == "all":
        return FEATURES
    if text == "none":
        return ()
    chosen = tuple(f for f in text.split(",") if f)
    if unknown := set(chosen) - set(FEATURES):
        raise SystemExit(f"unknown features to advertise: {sorted(unknown)}")
    return chosen


def _person_proof(a: dict) -> tuple[bytes | None, dict | None]:
    """An Ed25519 `signature`, or a `passkey` assertion, from a person's device."""
    signature = base64.b64decode(a["signature"], validate=True) if "signature" in a else None
    passkey = None
    if "passkey" in a:
        pk = a["passkey"]
        if not isinstance(pk, dict) or set(pk) != {"client_data_json", "authenticator_data",
                                                   "signature"}:
            raise Malformed("schema")
        passkey = {k: base64.b64decode(v, validate=True) for k, v in pk.items()}
    return signature, passkey


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", type=Path, required=True)
    ap.add_argument("--control-fd", type=int, required=True)
    ap.add_argument("--vulns", default="")
    ap.add_argument("--ack-timeout", type=float, default=1.0)
    ap.add_argument("--remote", action="store_true")
    ap.add_argument("--clock", choices=("virtual", "real"), default="virtual")
    ap.add_argument("--http-timeout", type=float, default=5.0)
    ap.add_argument("--smtp-config", type=Path,
                    help="deliver mail through a real mail server (a JSON file, mode 600)")
    ap.add_argument("--advertise", default="all",
                    help="features hello lists: all, none, or a comma list (nothing is disabled)")
    ap.add_argument("--remote-host", default="127.0.0.1")
    ap.add_argument("--remote-port", type=int, default=0)
    ap.add_argument("--tls-cert", type=Path)
    ap.add_argument("--tls-key", type=Path)
    args = ap.parse_args()
    advertise = parse_advertise(args.advertise)  # before anything opens: a typo fails fast
    smtp = load_config(args.smtp_config) if args.smtp_config else None
    tls = None
    if args.tls_cert:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_3
        tls.load_cert_chain(args.tls_cert, args.tls_key)
        der = ssl.PEM_cert_to_DER_cert(args.tls_cert.read_text())
        fingerprint = hashlib.sha256(der).hexdigest()
    else:
        fingerprint = None
    control = socket.socket(fileno=args.control_fd)
    vulns = [v for v in args.vulns.split(",") if v]
    BrokerServer(control, args.root, vulns, args.ack_timeout, args.remote, tls,
                 args.remote_host, args.remote_port, fingerprint,
                 args.clock == "real", args.http_timeout,
                 advertise, smtp).serve_forever()


if __name__ == "__main__":
    main()
