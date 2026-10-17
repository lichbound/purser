"""Outbound worker TLS channel, durable bootstrap and per-connection framing."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import ssl
import threading
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from .client import Features, ReplyLost, canonical, decode, encode, pinned_socket, receive, transmit
from .recovery import RecoveryRequired
from .transport import REPLY_SECONDS, WorkerProxy

PORT = 8744
VULNERABILITIES = frozenset({"channel_token", "channel_expiry", "channel_challenge", "channel_signature",
                             "channel_sequence", "channel_key_separation", "bundle_mode"})


def secret_file(path, value):
    from .worker import save
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    save(path, value)


def channel_message(challenge, peer):
    return b"bosun-channel-v1\n" + challenge.encode("ascii") + b"\n" + peer.encode("ascii") + b"\n"


class Frames:
    def __init__(self, sock, *, vulnerabilities=()):
        self.sock, self.sent, self.seen = sock, 0, 0
        self.vulnerabilities = set(vulnerabilities)

    def send(self, message):
        self.sent += 1
        transmit(self.sock, {"seq": self.sent, "message": message})

    def receive(self):
        frame = receive(self.sock)
        if set(frame) != {"seq", "message"} or type(frame["seq"]) is not int or not isinstance(frame["message"], dict):
            raise ReplyLost("invalid channel frame")
        if "channel_sequence" not in self.vulnerabilities and frame["seq"] != self.seen + 1:
            raise ReplyLost("replayed or out-of-order channel frame")
        self.seen = frame["seq"]
        return frame["message"]

    def close(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()


class RemoteProxy(WorkerProxy):
    def __init__(self, peer):
        super().__init__(None, None, peer)
        self.ready = threading.Condition()
        self.channel = None
        self.bound_channel = None

    def attach(self, channel):
        with self.ready:
            if self.channel:
                self.channel.close()
            self.channel = self.pipe = channel
            self.bound_channel = None
            self.ready.notify_all()

    def _connection(self):
        with self.ready:
            if not self.ready.wait_for(lambda: self.channel is not None, timeout=20):
                raise ReplyLost("worker has not connected")
            return self.channel

    def send(self, request):
        channel = self._connection()
        channel.sock.settimeout(self.reply_wait)
        if self.assignment and self.bound_channel is not channel and request["op"] != "assign":
            a = self.assignment
            channel.send({"id": "restore", "command": f"{a['run']}:{a['role']}:{a['generation']}:assign",
                          "context": {n: a[n] for n in ("run", "role", "generation")},
                          "op": "assign", "handle": None, "args": a})
            receipt = channel.receive()
            if receipt.get("re") != "restore" or receipt.get("result") != {"assigned": a["generation"]}:
                raise RecoveryRequired("worker refused restored assignment")
            self.bound_channel = channel
        self.active = channel
        channel.send(request)
        if request["op"] == "assign":
            self.bound_channel = channel

    def receive(self):
        return self.active.receive()

    def _call(self, op, handle, args):
        try:
            return super()._call(op, handle, args)
        except ReplyLost:
            with self.ready:
                if self.channel is getattr(self, "active", None):
                    self.channel = None
            raise

    def close(self):
        with self.ready:
            if self.channel:
                self.channel.close()
            self.channel = None


class ChannelServer:
    def __init__(self, directory, certificate, key, *, host="127.0.0.1", port=PORT, vulnerabilities=()):
        if set(vulnerabilities) - VULNERABILITIES:
            raise ValueError("unknown channel vulnerable control")
        self.vulnerabilities = set(vulnerabilities)
        directory = Path(directory)
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = directory / "channel.sqlite"
        fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
        os.close(fd)
        self.db = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS workers(peer TEXT PRIMARY KEY, token TEXT, expires REAL, used INTEGER, public TEXT)")
        self.lock, self.stop, self.proxies, self.threads = threading.Lock(), threading.Event(), {}, []
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.context.load_cert_chain(certificate, key)
        self.pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(Path(certificate).read_text())).hexdigest()
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind((host, port))
        self.listener.listen(16)
        self.listener.settimeout(0.2)
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self._accept, daemon=True)
        self.thread.start()

    def proxy(self, peer):
        with self.lock:
            return self.proxies.setdefault(peer, RemoteProxy(peer))

    def prepare(self, peer, ttl=600, *, reissue=False):
        from .client import PEER
        if not PEER.fullmatch(peer) or not 0 < ttl <= 3600:
            raise ValueError("invalid channel bootstrap")
        token = encode(secrets.token_bytes(32))
        with self.lock:
            row = self.db.execute("SELECT used,expires FROM workers WHERE peer=?", (peer,)).fetchone()
            digest = hashlib.sha256(token.encode()).hexdigest()
            if row:
                if not reissue or row[0] or time.time() >= row[1]:
                    raise RecoveryRequired("channel peer already exists; use its original worker state")
                self.db.execute("UPDATE workers SET token=? WHERE peer=?", (digest, peer))
            else:
                self.db.execute("INSERT INTO workers VALUES(?,?,?,0,NULL)", (peer, digest, time.time() + ttl))
        return token

    def authenticate(self, proof, challenge):
        if (not isinstance(proof, dict) or set(proof) not in
                ({"peer", "challenge", "signature"}, {"peer", "challenge", "signature", "public", "token"})):
            raise RecoveryRequired("channel authentication refused")
        peer = proof["peer"]
        with self.lock:
            if self.stop.is_set():
                raise RecoveryRequired("channel server is stopping")
            row = self.db.execute("SELECT token,expires,used,public FROM workers WHERE peer=?", (peer,)).fetchone()
            if row is None:
                raise RecoveryRequired("channel authentication refused")
            token_hash, expires, used, public = row
            first = "token" in proof
            if first:
                if ("channel_token" not in self.vulnerabilities and
                        (used or not hmac.compare_digest(token_hash, hashlib.sha256(proof["token"].encode()).hexdigest()))):
                    raise RecoveryRequired("channel token refused")
                if "channel_expiry" not in self.vulnerabilities and time.time() >= expires:
                    raise RecoveryRequired("channel token expired")
                public = proof["public"]
            elif not used or not public:
                raise RecoveryRequired("channel authentication refused")
            if "channel_challenge" not in self.vulnerabilities and proof["challenge"] != challenge:
                raise RecoveryRequired("channel challenge refused")
            if "channel_signature" not in self.vulnerabilities:
                try:
                    Ed25519PublicKey.from_public_bytes(decode(public)).verify(
                        decode(proof["signature"]), channel_message(proof["challenge"], peer))
                except (ValueError, InvalidSignature):
                    raise RecoveryRequired("channel signature refused") from None
            if first:
                self.db.execute("UPDATE workers SET used=1,public=? WHERE peer=?", (public, peer))
        return peer

    def _accept(self):
        while not self.stop.is_set():
            try:
                raw, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            thread = threading.Thread(target=self._handshake, args=(raw,), daemon=True)
            self.threads.append(thread)
            thread.start()

    def _handshake(self, raw):
        conn = None
        owned = False
        try:
            raw.settimeout(10)
            conn = self.context.wrap_socket(raw, server_side=True)
            challenge = encode(secrets.token_bytes(32))
            transmit(conn, {"challenge": challenge})
            peer = self.authenticate(receive(conn), challenge)
            transmit(conn, {"authenticated": peer})
            conn.settimeout(REPLY_SECONDS)  # the coordinator's side waits out a long compute
            with self.lock:
                if not self.stop.is_set():
                    self.proxies.setdefault(peer, RemoteProxy(peer)).attach(Frames(conn, vulnerabilities=self.vulnerabilities))
                    owned = True
        except (OSError, ValueError, KeyError, TypeError, RecoveryRequired):
            if conn:
                try:
                    transmit(conn, {"error": "channel authentication refused"})
                except OSError:
                    pass
        finally:
            if not owned:
                (conn or raw).close()

    def close(self):
        with self.lock:
            self.stop.set()
            proxies = list(self.proxies.values())
        self.listener.close()
        self.thread.join(2)
        for proxy in proxies:
            proxy.close()
        deadline = time.monotonic() + 2
        for thread in self.threads:
            thread.join(max(0, deadline - time.monotonic()))
        with self.lock:
            self.db.close()


def channel_identity(directory, client, *, vulnerabilities=()):
    path = directory / "channel-key.json"
    if path.exists():
        raw = decode(json.loads(path.read_text())["key"])
    else:
        raw = Ed25519PrivateKey.generate().private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        secret_file(path, {"key": encode(raw)})
    key = Ed25519PrivateKey.from_private_bytes(raw)
    if "channel_key_separation" not in vulnerabilities and key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw) == client.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw):
        raise RecoveryRequired("channel key must differ from Purser key")
    return key


def connect_channel(bundle, key, token=None):
    conn = pinned_socket(bundle["channel_address"], bundle["channel_pin"])
    try:
        challenge = receive(conn)["challenge"]
        proof = {"peer": bundle["peer"], "challenge": challenge,
                 "signature": encode(key.sign(channel_message(challenge, bundle["peer"])))}
        if token:
            proof.update(token=token, public=encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)))
        transmit(conn, proof)
        if receive(conn) != {"authenticated": bundle["peer"]}:
            raise RecoveryRequired("channel authentication refused")
        conn.settimeout(20)  # Idle/half-open channels reconnect with the same key.
        return Frames(conn)
    except BaseException:
        conn.close()
        raise


def read_bundle(path, *, vulnerabilities=()):
    if "bundle_mode" not in vulnerabilities and path.stat().st_mode & 0o077:
        raise RecoveryRequired("bootstrap bundle must be mode 0600")
    return json.loads(path.read_text())


def prepare_bundle(ledger, coordinator, server, run, parent, role, path, *, gateway_address, channel_address):
    from .recovery import Commands
    from .workflow import STEPS, grant_seconds
    if role not in STEPS:
        raise ValueError("unknown remote role")
    coordinator.negotiate()
    path = Path(path)
    peer = f"{run}_{role}"
    if path.exists():
        bundle = read_bundle(path)
        if (bundle["peer"], bundle["gateway_pin"], bundle["channel_pin"]) != (peer, coordinator.fingerprint, server.pin):
            raise RecoveryRequired("bundle identity or pins changed")
        proxy = server.proxy(peer)
        proxy.configured_effect_seconds = coordinator.configured_effect_seconds
        return proxy
    commands = Commands(ledger, {coordinator.peer: coordinator})
    cid = f"{run}:{role}:0:invite"
    row = ledger.one("SELECT request FROM outbox WHERE id=?", (cid,))
    args = json.loads(row["request"])["args"] if row else {
        "name": peer, "ops": [], "objects": [],
        "expires_in": grant_seconds(coordinator.describe(parent)["expires_in"])}
    invitation = commands.execute(cid, run, coordinator.peer, "invite", parent, args)
    if invitation["certificate_sha256"] != coordinator.fingerprint:
        raise RecoveryRequired("invitation pin differs from authenticated gateway")
    if invitation["code"] is None:
        invitation = coordinator.invite_reissue(parent, invitation["invite"])
    token = server.prepare(peer, reissue=True)
    secret_file(path, {"gateway_address": gateway_address, "gateway_pin": coordinator.fingerprint,
        "invitation_code": invitation["code"], "channel_address": channel_address,
        "channel_pin": server.pin, "channel_token": token, "peer": peer,
        "effect_seconds": coordinator.configured_effect_seconds})
    proxy = server.proxy(peer)
    proxy.configured_effect_seconds = coordinator.configured_effect_seconds
    return proxy
