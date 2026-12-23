"""Purser as a standing service (D28, note 66, phase 1).

    python3 -m purser.service --state ~/.purser/service

Unlike the lab's `broker_server`, nothing hands this process a control
channel. It starts on its own, keeps everything in its state directory,
and survives restarts:

- **State:** `STATE/broker.db`, `STATE/store`, the TLS certificate in
  `STATE/tls` (made once, so remote agents keep the same pin), and the
  operator socket. The directory is owner-only.
- **The real clock** always. Remote agents connect over TLS 1.3 with
  signed sessions, on `remote_host:remote_port` (LAN, 0.0.0.0:8753 by
  default, clear of the lab's 8742-8745), through a listener in a sandbox
  of its own (D33-C7, `purser/fronts.py`). Local agents connect the same
  way; no one hands the gateway a socket and a name.
- **The operator socket** (`STATE/operator.sock`, owner-only, and only
  this user's processes, checked by the kernel's peer credentials) takes
  operator operations only. Test-only operations (pause points, clock
  changes, attaching a peer or receiver, the unfiltered journal, journal
  room, registering keys directly) are refused, and the refusal is
  journaled. `purser.admin` is its command-line client.
- **The portal** (D33, `purser/portal.py`), when `service.json` has a `portal`
  entry: a person's own view over HTTPS at a real host name, signed in with a
  passkey bound to that origin. Its web server is in another sandbox (D33-C6).
- **One instance per state directory**, by an exclusive lock.
- **Stops cleanly** on SIGTERM or SIGINT (systemd's stop). In-flight
  effects settle as usual; anything a stop interrupts is resolved by
  recovery on the next start.

Without configured root-request caps the service reports interim mode.
Configuring caps cuts over to person-signed roots: operator root.issue and
root.invite are refused thereafter, including if the caps are removed.
Old grants retain their expiry and revocation rules. See protocol.md.
"""

from __future__ import annotations

import argparse
import datetime
import fcntl
import hashlib
import json
import os
import signal
import socket
import ssl
import struct
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlparse

from . import health
from . import portal as portal_mod
from . import push as push_mod
from . import operator_views as views
from . import snapshot as snapshot_mod
from . import envelope_change, fronts, networks
from .broker import ENROLL_SECONDS, FEATURES, INVITE_TTL, Denied, admission_limits
from .broker_server import FIRST_LINK_SECONDS, BrokerServer, STATE_OPS
from .clock import network_time
from .remote import PEER_NAME
from .smtp import MAIL_EFFECT_SECONDS, load_config
from .locker import FileBackend, LinuxTpmBackend, TpmBackend, Locked
from .root_requests import limits as root_limits
from .wire import recv_frame, send_frame

DEFAULTS = {"remote_host": "0.0.0.0", "remote_port": 8753, "http_timeout": 30.0,
            "ack_timeout": 5.0, "smtp_config": None,
            "settle_seconds": 60, "health_seconds": 300, "locker": "tpm",
            "root_request_caps": None, "limits": None,  # loops: 0 disables; limits: D32-C1 defaults
            "portal": None,  # D33: the person's HTTPS portal; None: off
            "networks": None}  # D36(8): networks to accept beyond private ones and Tailscale's
CONFIG_KEYS = set(DEFAULTS)
CERT_DAYS = 825
CLOCK_LOOK_SECONDS = (2.0, 60.0)  # after a reboot: how often to look for network time, at first and after 2 minutes

# What the operator may do. Everything else the lab's control channel accepts is refused.
OPERATOR_OPS = {"status", "store.create", "store.bind_name", "http.credential", "pair.open",
                "reconcile", "session.revoke", "pool", "clock.read", "recovered", "remote.port",
                "root.issue", "root.list", "root.invite", "root.revoke",
                "account.add", "account.list", "account.rotate", "account.revoke", "account.policy", "account.import-mail", "account.adopt", "view.accounts",
                "object.assign_owners", "object.list", "mount.add", "mount.sync", "mount.list",
                "view.journal", "view.grants", "view.effects", "view.approvals", "view.agents",
                "view.portal", "view.devices", "portal.signout", "check",
                "person.add", "person.pending", "person.confirm", "person.decline", "snapshot",
                "envelope.show", "envelope.change", "clock.confirm"}
VIEWS = {"view.grants", "view.effects", "view.approvals", "view.agents", "view.accounts"}
TEST_ONLY = {"peer.attach", "receiver.attach", "adapter.attach", "clock.advance", "clock.certain",
             "pause.arm", "resume", "journal", "journal.room", "issue_root", "revoke_grant",
             "human.register", "human.revoke", "session.register", "shutdown", "operation.origin"}

# Service-level vulnerable controls, for tests only. The command line can't turn any on:
# tests start the service through testsupport/lab_switches.py, which calls `main` with them.
SERVICE_VULNERABILITIES = frozenset({
    "operator_test_ops",     # the operator socket accepts the lab's test-only operations
    "open_operator_socket",  # the operator socket is world-writable, and any user may speak on it
    "operator_reads_tokens",  # the grants view includes each grant's token: its handle
    "operator_unsigned_roots",  # operator can issue/invite even after signed-root cutover
    "operator_forget_signed_cutover",  # removing configuration reopens unsigned root issuance
    "operator_unsigned_person_accounts",  # person credential changes apply without an owner's signature
    "health_unlocked_config",  # health builds a mail receiver and decrypts outside the broker lock
    "health_uncaught_errors",  # one failing account check ends the background health loop
    "pane_shows_session_tokens",  # the portal view includes each session's token hash (D33-C4)
    "pane_shows_push_endpoints",  # the notices view includes each subscription's full endpoint
    "pane_shows_device_keys",  # the devices view includes keys and credential IDs
    "clock_ignores_network",  # after a reboot the clock is confirmed whether or not network time agrees
    "any_network",  # both listeners take a connection from any address (D36(8))
}) | envelope_change.VULNERABILITIES


def make_certificate(directory: Path) -> tuple[Path, Path]:
    """The gateway's own self-signed certificate, made once. Clients pin its SHA-256."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    cert_path, key_path = directory / "cert.pem", directory / "key.pem"
    if cert_path.exists() and key_path.exists():
        return cert_path, key_path
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "purser-service")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=CERT_DAYS))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path


def load_settings(state: Path, args) -> dict:
    settings = dict(DEFAULTS)
    path = state / "service.json"
    if path.exists():
        given = json.loads(path.read_text())
        if not isinstance(given, dict) or set(given) - CONFIG_KEYS:
            raise ValueError(f"{path}: only {sorted(CONFIG_KEYS)}")
        settings.update(given)
    for key in CONFIG_KEYS:
        value = getattr(args, key, None)
        if value is not None:
            settings[key] = value
    if settings["locker"] not in {"file", "tpm", "linux-tpm"}:
        raise ValueError("locker must be tpm (Windows, through WSL), linux-tpm (systemd-creds), "
                         "or explicitly file for a lab")
    settings["root_request_caps"] = root_limits(settings["root_request_caps"])
    settings["limits"] = admission_limits(settings["limits"])
    settings["portal"] = portal_mod.settings(settings["portal"])
    networks.extra(settings["networks"])
    return settings


class Service:
    def __init__(self, state: Path, settings: dict, vulns=()):
        self.state = state
        self.vulns = set(vulns)
        broker_vulns = [v for v in vulns
                        if v not in SERVICE_VULNERABILITIES | portal_mod.VULNERABILITIES | push_mod.VULNERABILITIES
                        | fronts.VULNERABILITIES
                        | snapshot_mod.VULNERABILITIES]
        cert, key = make_certificate(state / "tls")
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, key)  # fail now, plainly, on a bad one
        self.fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
        smtp_path = Path(settings["smtp_config"]).expanduser() if settings["smtp_config"] else None
        smtp = load_config(smtp_path) if smtp_path and smtp_path.exists() else None
        backend = (FileBackend(state, vulns) if settings["locker"] == "file" else
                   LinuxTpmBackend(vulns=vulns) if settings["locker"] == "linux-tpm" else TpmBackend(state))
        added = None if "any_network" in self.vulns else settings.get("networks") or []
        listener = socket.create_server((settings["remote_host"], int(settings["remote_port"])), backlog=64)
        self.server = BrokerServer(None, state, broker_vulns, settings["ack_timeout"], True,
                                   certificate_sha256=self.fingerprint, real_clock=True,
                                   http_timeout=float(settings["http_timeout"]),
                                   advertise=FEATURES, smtp=smtp, locker_backend=backend, listener=listener)
        front_vulns = [v for v in vulns if v in fronts.VULNERABILITIES]
        self.agents = fronts.AgentFront(listener, cert.read_text(), key.read_text(), added, self.server.connect,
                                        front_vulns)
        self.server.effect_seconds["mail.send"] = MAIL_EFFECT_SECONDS
        b = self.server.broker
        b.root_requests.caps = root_limits(settings.get("root_request_caps"))
        b.limits = admission_limits(settings.get("limits"))
        # Once cut over, deleting the config cannot reopen unsigned issuance.
        if b.root_requests.caps is not None:
            with b.lock, b._tx():
                b._set_meta("signed_roots", True)
        self.signed_roots = bool(b._meta("signed_roots", False))
        if "operator_forget_signed_cutover" in self.vulns:
            self.signed_roots = b.root_requests.caps is not None
        if self.signed_roots:
            self.server.advertise = (*self.server.advertise, "root_requests")
            b.account_changes.enabled = True
            self.server.advertise = (*self.server.advertise, "account_changes")
        self.started = time.time()
        self.settings = settings
        self.envelope_lock = threading.Lock()  # `envelope change` (step 61)
        self.stopping = threading.Event()
        self.smtp_cfg = {k: v for k, v in smtp.items() if k != "password"} if smtp else None
        self.settling = {"every": float(settings["settle_seconds"]), "last": None, "settled": 0,
                         "error": None}
        self.health = {"every": float(settings["health_seconds"]), "checked": None, "tools": {}}
        self.operator = self._open_operator_socket()
        portal_vulns = [v for v in vulns if v in portal_mod.VULNERABILITIES | fronts.VULNERABILITIES]
        self.portal = (portal_mod.Portal(b, settings["portal"], portal_vulns,
                                         pairing=lambda code: self.server.take_pairing(code, portal=True),
                                         open_pairing=lambda person, authority: self.server._open_pairing(
                                             person, authority, ENROLL_SECONDS),
                                         agent_gateway=lambda: {
                                             "host": settings["remote_host"],
                                             "port": self.server.listener.getsockname()[1],
                                             "certificate_sha256": self.fingerprint},
                                         agent_removed=self.server.close_session,
                                         networks=added, operate=self.operate)
                       if settings.get("portal") else None)
        # The two that face the network, each in its own sandbox (D33-C6, D33-C7).
        self.fronts = {"agents": self.agents, **({"portal": self.portal.front} if self.portal else {})}
        self.notifier = None
        if self.portal:  # the signed `pair` action names it, for the QR code (D33-C1)
            self.server.portal_origin = settings["portal"]["origin"]
            p = settings["portal"]
            self.notifier = push_mod.Notifier(b, self.portal, p["push_contact"], extra_hosts=p["push_hosts"],
                                              cafile=p["push_ca"],
                                              vulns=[v for v in vulns if v in push_mod.VULNERABILITIES])
            self.portal.notifier = self.notifier

    # ---- the operator socket ----

    def _open_operator_socket(self) -> socket.socket:
        path = self.state / "operator.sock"
        if path.exists():
            path.unlink()  # a stale socket from a crash; the lock says no one else is running
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old = os.umask(0o177)
        try:
            sock.bind(str(path))
        finally:
            os.umask(old)
        os.chmod(path, 0o666 if "open_operator_socket" in self.vulns else 0o600)
        sock.listen(8)
        threading.Thread(target=self._accept_operators, args=(sock,), daemon=True).start()
        return sock

    def _accept_operators(self, listener: socket.socket) -> None:
        while not self.stopping.is_set():
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve_operator, args=(conn,), daemon=True).start()

    def _same_user(self, conn: socket.socket) -> bool:
        creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _, uid, _ = struct.unpack("3i", creds)
        return uid == os.getuid() or "open_operator_socket" in self.vulns

    def _serve_operator(self, conn: socket.socket) -> None:
        with conn:
            if not self._same_user(conn):
                return  # another user on this machine gets nothing, not even a refusal
            while not self.stopping.is_set():
                try:
                    msg = recv_frame(conn)
                except (EOFError, OSError, ValueError):
                    return
                op, args = msg.get("op"), msg.get("args") or {}
                try:
                    result = self.operate(op, args)
                    reply = {"re": msg.get("id"), "ok": True, "result": result}
                except Refused as exc:
                    reply = {"re": msg.get("id"), "ok": False,
                             "error": {"code": "refused", "reason": exc.reason}}
                except Exception as exc:  # an operator's mistake, reported, not fatal
                    reply = {"re": msg.get("id"), "ok": False,
                             "error": {"code": "failed", "reason": f"{type(exc).__name__}: {exc}"}}
                try:
                    send_frame(conn, reply)
                except OSError:
                    return

    def operate(self, op, args: dict):
        b = self.server.broker
        if op not in OPERATOR_OPS:
            if op in TEST_ONLY and "operator_test_ops" in self.vulns:
                return self._lab_control(op, args)
            with b.lock:
                b.journal.record("operator_refused", op=str(op)[:64])
            raise Refused("test_only" if op in TEST_ONLY else "unknown_op")
        if op == "status":
            return self.status()
        if op.startswith("account."):
            if op == "account.list":
                with b.lock:
                    return views.accounts(b, self.health["tools"])
            if op == "account.adopt":
                return b.account_changes.prepare_operator("adopt", args["name"], idem=args.get("idem"))
            if self.signed_roots:
                name = (args.get("owner", "") + "/" + args.get("label", "icloud-mail")
                        if op == "account.import-mail" else args.get("name", ""))
                if name.split("/", 1)[0] != "service":
                    if op == "account.revoke":
                        return b.account_revoke(name, emergency=True)
                    if (op in {"account.add", "account.rotate", "account.import-mail"}
                            and "operator_unsigned_person_accounts" not in self.vulns):
                        return self._prepare_account(op, name, args)
            if "idem" in args:
                raise ValueError("operation IDs are supported for staged person-account changes")
            if op == "account.add":
                if args.get("kind") == "mail":
                    owner, label = args["name"].split("/", 1)
                    return b.account_import_mail(args["path"], owner, label,
                                                 policy=args.get("policy"), budget=args.get("budget"))
                return b.account_add(**args)
            if op == "account.import-mail":
                return b.account_import_mail(**args)
            return getattr(b, op.replace(".", "_"))(**args)
        if op == "snapshot":  # D35-C3, step 57: the database and store together, under the lock
            return self._snapshot(args)
        if op == "envelope.show":
            with b.lock:
                return envelope_change.show(b.root_requests.caps, args.get("person"))
        if op == "envelope.change":  # W12(a), D35-C7: change a person's envelope while running
            return envelope_change.change(self, args)
        if op == "clock.confirm":  # D7: the operator says the machine's time is right after a reboot
            return {"confirmed": self._confirm_clock("operator", action=op), "certain": True}
        if op == "check":  # read-only: is this service set up right? (purser/check.py)
            from . import check
            return check.live(self)
        if op == "view.portal":
            return self._portal_view()
        if op.startswith("person."):
            return self._person(op, args)
        if op == "view.devices":
            with b.lock:
                return views.devices(b, self.vulns)
        if op == "portal.signout":
            person = args.get("person")
            if person is not None and not isinstance(person, str):
                raise ValueError("person: a name, or none for everyone")
            if self.portal is None:
                raise ValueError("no portal is configured")
            ended = self.portal.sign_out_all(person)
            with b.lock:
                b.journal.record("operator", action=op, person=person, ended=ended)
            return {"signed_out": ended}
        if op == "view.journal":
            with b.lock:
                return views.journal_since(b, args.get("after", 0), args.get("limit", 200))
        if op in VIEWS:
            with b.lock:
                if op == "view.accounts":
                    return views.accounts(b, self.health["tools"])
                if op == "view.grants":
                    return views.grants(b, self.vulns)
                return getattr(views, op.split(".", 1)[1])(b)
        if op.startswith("root."):
            return self._root(op, args)
        if op == "object.list":
            with b.lock:
                return b.objects.operator_view()
        if op == "store.create" and self.signed_roots and not args.get("owner"):
            raise ValueError("signed mode: a new object needs --owner (D31)")
        result = self._lab_control(op, args)
        if op in ("store.create", "store.bind_name", "http.credential", "pair.open",
                  "session.revoke", "reconcile", "object.assign_owners", "mount.add", "mount.sync"):
            with b.lock:
                b.journal.record("operator", action=op, **_audit(op, args))
        return result

    def _snapshot(self, args) -> dict:
        path = args.get("path")
        if not isinstance(path, str) or not os.path.isabs(path):
            raise ValueError("path: an absolute directory to create")
        b = self.server.broker
        result = snapshot_mod.take(self.state, b.db, b.lock, Path(path), clock=b.clock,
                                   locker=self.settings["locker"],
                                   vulns=self.vulns & snapshot_mod.VULNERABILITIES)
        with b.lock:
            b.journal.record("operator", action="snapshot", path=result["snapshot"],
                             manifest_sha256=result["manifest_sha256"], schema=result["schema"])
        return result

    def _prepare_account(self, op, name, args):
        """Only the operator socket may read an import file or stage for someone else."""
        b = self.server.broker
        if args.get("policy") is not None or args.get("budget") is not None:
            raise ValueError("person accounts use their grant budgets")
        if op == "account.import-mail" or op == "account.add" and args.get("kind") == "mail":
            cfg = load_config(args["path"])
            auth = {k: cfg.pop(k) for k in ("username", "password")}
            result = b.account_changes.prepare_operator("add", name, {"kind": "mail", "config": cfg},
                                                        auth, args.get("idem"))
            return {**result, "source_retained": True}
        if op == "account.rotate":
            params = {k: v for k, v in args.items() if k in {"idempotent", "window"}}
            return b.account_changes.prepare_operator("rotate", name, params, args["credential"], args.get("idem"))
        params = {k: v for k, v in args.items() if k in {"kind", "config", "header", "idempotent", "window"}}
        return b.account_changes.prepare_operator("add", name, params, args["credential"], args.get("idem"))

    def _lab_control(self, op, args):
        if op in STATE_OPS:
            with self.server.broker.lock:
                return self.server._control(op, args)
        return self.server._control(op, args)

    def status(self) -> dict:
        clock = self.server.clock
        return {"version": 1, "state": str(self.state), "uptime": round(time.time() - self.started, 1),
                "certificate_sha256": self.fingerprint,
                "remote": f"{self.settings['remote_host']}:{self.server.listener.getsockname()[1]}",
                "clock": {"certain": clock.certain}, "features": list(self.server.advertise),
                "effect_seconds": self.server.effect_seconds,
                "mail": "smtp" if self._has_mail_accounts() else "none",
                "journal_entries": len(self.server.journal), **self._counts(),
                "limits": dict(self.server.broker.limits),
                "refused_connections": self.server.refused_connections,
                "refused_sources": sum(f.refused_sources for f in self.fronts.values()),
                "listeners": {name: f.status() for name, f in self.fronts.items()},
                "dropped_unsigned": self.server.dropped_unsigned,
                "schema": self.server.broker.schema["to"],
                "locker": self.server.broker.locker.status(),
                **({"legacy_mail_ignored": self.server.broker.legacy_mail_ignored}
                   if self.server.broker.legacy_mail_ignored else {}),
                "root_authority": {"mode": "signed" if self.signed_roots else "interim",
                                   "requests_enabled": self.server.broker.root_requests.caps is not None,
                                   "caps": self.server.broker.root_requests.caps},
                "settling": dict(self.settling), "health": {**self.health, "tools": dict(self.health["tools"])},
                "portal": ({"origin": self.settings["portal"]["origin"], "port": self.portal.port,
                            "sessions": len(self.portal.sessions),
                            "push": {"available": self.notifier.available, **self.notifier.stats,
                                     "subscriptions": self._push_count()}} if self.portal else None)}

    def _portal_view(self) -> dict:
        """What the operator may see of the portal (D33-C4): never a token, its hash, or an endpoint."""
        if self.portal is None:
            return {"portal": None}
        sessions = self.portal.sessions_view(with_hashes="pane_shows_session_tokens" in self.vulns)
        b = self.server.broker
        with b.lock:
            rows = b.db.execute("SELECT device, peer, endpoint, created_at FROM push_subscriptions "
                                "ORDER BY created_at, device").fetchall()
        subscriptions = [{"device": did, "person": peer, "host": urlparse(endpoint).hostname,
                          **({"endpoint": endpoint} if "pane_shows_push_endpoints" in self.vulns else {})}
                         for did, peer, endpoint, _ in rows]
        return {"portal": {"origin": self.settings["portal"]["origin"], "port": self.portal.port,
                           "listener": self.portal.front.status(), "sessions": sessions,
                           "push": {"available": self.notifier.available, **self.notifier.stats,
                                    "subscriptions": subscriptions}}}

    def _push_count(self) -> int:
        b = self.server.broker
        with b.lock:
            return b.db.execute("SELECT COUNT(*) FROM push_subscriptions").fetchone()[0]

    def _has_mail_accounts(self):
        with self.server.broker.lock:
            return any(a.kind == "mail" for a in self.server.broker.accounts.all())

    def _counts(self) -> dict:
        b = self.server.broker
        with b.lock:
            return views.summary(b)

    # ---- a person's first key, in the portal (D35(3), step 55) ----

    def _person(self, op: str, a: dict):
        """`person add`: a portal-only window for a person with no key yet, whose first key
        then waits for the operator to compare its fingerprint and confirm it (D20)."""
        b = self.server.broker
        person = a.get("person")
        if not isinstance(person, str) or not PEER_NAME.fullmatch(person):
            raise ValueError("person: a peer name")
        if op == "person.pending":
            return {"person": person, "pending": b.first_keys_pending(person),
                    "enrolled": b.person_enrolled(person)}
        if op in ("person.confirm", "person.decline"):
            try:
                result = (b.confirm_first_key(person, a.get("device"), a.get("fingerprint")) if op == "person.confirm"
                          else b.decline_first_key(person, a.get("device")))
            except Denied as d:
                raise Refused(d.reason) from None
            with b.lock:
                b.journal.record("operator", action=op, person=person, device=a.get("device"))
            return result
        # person.add
        if self.portal is None:
            raise Refused("no_portal")  # the helper's `pair open` is the way without one
        if b.person_enrolled(person):  # never starts a recovery: that is `pair open`, on purpose
            raise Refused("already_enrolled")
        if a.get("recipients") is not None:  # their limits first, so a link never comes without them (D36(4))
            envelope_change.first(self, person, a["recipients"])
        window = self.server._open_pairing(person, None, FIRST_LINK_SECONDS, portal_only=True)
        with b.lock:
            b.journal.record("operator", action=op, person=person)
        return {"person": person, "code": window["code"], "expires_in": window["expires_in"],
                "portal": window["portal"]}

    # ---- observing/stopping roots, and pre-cutover interim issuance ----

    def _root(self, op: str, a: dict):
        """Public broker methods take the broker's lock themselves; direct reads take it here."""
        b = self.server.broker
        if (op in {"root.issue", "root.invite"} and self.signed_roots
                and "operator_unsigned_roots" not in self.vulns):
            with b.lock:
                b.journal.record("operator_refused", op=op, reason="person_signature_required")
            raise Refused("person_signature_required")
        if op == "root.issue":
            handle = b.issue_root(a["holder"], ops=a["ops"], objects=a.get("objects", ()),
                                  recipients=a.get("recipients", ()), expires_in=a["expires_in"],
                                  pools=a.get("pools"), max_recipients=a.get("max_recipients"),
                                  endpoints=a.get("endpoints", ()), writes=a.get("writes"),
                                  pins=a.get("pins"), accounts=a.get("accounts", ()))
            with b.lock:
                gid = b._grant_by_token(handle).gid
                b.journal.record("operator", action="root.issue", grant=gid, holder=a["holder"],
                                 interim=True)
            return {"grant": gid}  # the handle stays inside the gateway
        if op == "root.list":
            with b.lock:
                now = b.clock.now()
                rows = b.db.execute("SELECT gid, holder, ops, expires_at, revoked, pools, accounts FROM grants "
                                    "WHERE parent IS NULL ORDER BY rowid").fetchall()
            return {"roots": [{"grant": gid, "holder": holder, "ops": json.loads(ops),
                               "expires_in": round(max(0.0, expires_at - now), 1),
                               "status": "revoked" if revoked else
                               ("expired" if expires_at <= now else "active"),
                               "pools": json.loads(pools), "accounts": json.loads(accounts)}
                              for gid, holder, ops, expires_at, revoked, pools, accounts in rows]}
        with b.lock:
            row = b.db.execute("SELECT 1 FROM grants WHERE gid = ? AND parent IS NULL",
                               (a.get("grant"),)).fetchone()
            grant = b._grant(a["grant"]) if row else None
            if grant is None:
                raise Refused("unknown_root")
            if op == "root.revoke":
                with b._tx():
                    b.db.execute("UPDATE grants SET revoked = 1 WHERE gid = ?", (grant.gid,))
                    b.journal.record("revoke", protected=True, grant=grant.gid, by="operator")
                return {}
        # root.invite: an agent enrolls under this root with its own key, as with agent.invite.
        invitation = b.invite(grant.holder, grant.token, name=a["name"], ops=a["ops"],
                              objects=a.get("objects", ()), recipients=a.get("recipients", ()),
                              expires_in=a["expires_in"], max_sends=a.get("max_sends"),
                              max_recipients=a.get("max_recipients"),
                              invite_seconds=a.get("invite_seconds", INVITE_TTL),
                              endpoints=a.get("endpoints", ()), writes=a.get("writes"),
                              pins=a.get("pins"), accounts=a.get("accounts"))
        with b.lock:
            b.journal.record("operator", action="root.invite", grant=grant.gid, name=a["name"],
                             invite=invitation["invite"], interim=True)
        return {**invitation, "certificate_sha256": self.fingerprint,
                "gateway_port": self.server.listener.getsockname()[1]}

    # ---- in the background (phase 3) ----

    def settle(self) -> list:
        """Ask the receiver about every uncertain effect, as the operator's `reconcile` does."""
        try:
            records = self.server.broker.reconcile()
            self.settling.update(last=time.time(), settled=self.settling["settled"] + len(records),
                                 error=None)
            return records
        except Exception as exc:  # noqa: BLE001  (reported, retried next time)
            self.settling.update(last=time.time(), error=f"{type(exc).__name__}: {exc}"[:300])
            return []

    def check_health(self) -> dict:
        b = self.server.broker
        with b.lock:
            accounts = b.accounts.all()
        tools = {}
        for a in accounts:
            try:
                with b.lock:
                    b.locker.check(a.credential_ref)
                    cfg = (b.mail_health_config(a) if a.kind == "mail"
                           and "health_unlocked_config" not in self.vulns else None)
                if a.kind == "http":
                    tools[a.name] = health.check_origin(a.config["origin"])
                else:
                    if cfg is None:
                        cfg = b._receiver_for_account(a).cfg
                    checks = health.check_all(cfg, [])  # network: never under the lock
                    tools[a.name] = {"ok": all(v["ok"] for v in checks.values()), "checks": checks}
            except Locked as exc:
                tools[a.name] = {"ok": False, "detail": exc.reason, "seconds": 0}
            except Exception as exc:
                if "health_uncaught_errors" in self.vulns:
                    raise
                tools[a.name] = {"ok": False, "detail": type(exc).__name__, "seconds": 0}
        self.health.update(checked=time.time(), tools=tools)
        return tools

    def _every(self, seconds: float, work) -> None:
        """Run `work` now, then every `seconds`, until the service stops."""
        while not self.stopping.is_set():
            work()
            if self.stopping.wait(seconds):
                return

    def _confirm_clock(self, kind: str, **entry) -> bool:
        """The clock is right again after a reboot. False: it already was."""
        b = self.server.broker
        with b.lock:
            if b.clock.certain:
                return False
            b.clock.certain = True
            b.journal.record(kind, **entry)
        return True

    def _watch_clock(self) -> None:
        """After a reboot, go on by itself once the machine's time agrees with the network's (D7-C2)."""
        while not self.server.broker.clock.certain:
            if network_time() or "clock_ignores_network" in self.vulns:
                self._confirm_clock("clock_confirmed", by="network time")
                return
            often, seldom = CLOCK_LOOK_SECONDS
            if self.stopping.wait(often if time.time() - self.started < 120 else seldom):
                return

    def start_background(self) -> None:
        threading.Thread(target=self._watch_clock, daemon=True).start()
        for seconds, work in ((self.settling["every"], self.settle), (self.health["every"], self.check_health)):
            if seconds > 0:
                threading.Thread(target=self._every, args=(seconds, work), daemon=True).start()

    # ---- running ----

    def run(self) -> None:
        # The handler only sets a flag. Setting the Event there could deadlock: a
        # signal handled while this thread holds the Event's internal lock (entering
        # wait()) would block forever reacquiring it.
        self.signalled = False

        def on_signal(*_):
            self.signalled = True
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, on_signal)
        schema = self.server.broker.schema
        if schema["applied"]:
            print(f"purser service: migrated state from schema {schema['from']} to {schema['to']} "
                  f"({', '.join(m['what'] for m in schema['applied'])}); copy saved at {schema['backup']}",
                  flush=True)
        self.agents.start()
        if self.portal:
            self.portal.start()
            self.notifier.start(self.settings["portal"]["push_interval"])
            print(f"purser service: portal {self.settings['portal']['origin']} on port {self.portal.port}",
                  flush=True)
        for front in self.fronts.values():  # usually well under a second; one that failed goes on trying
            while not (self.signalled or front.wait_tried(0.1)):
                pass
        print(f"purser service: state {self.state}; remote {self.status()['remote']}; "
              f"certificate {self.fingerprint}", flush=True)
        self.start_background()  # settling and health checks, from the first moment
        while not (self.signalled or self.stopping.is_set()):  # is_set() takes no lock
            time.sleep(0.1)
        self.stop()

    def stop(self) -> None:
        self.stopping.set()
        if self.portal:
            self.notifier.stop()
            self.portal.stop()
        self.agents.stop()
        try:
            self.operator.close()
            (self.state / "operator.sock").unlink(missing_ok=True)
        except OSError:
            pass
        self.server._shutdown()
        print("purser service: stopped", flush=True)


class Refused(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _audit(op: str, a: dict) -> dict:
    """What the journal keeps of an operator action: never a credential's value or a document."""
    if op == "http.credential":
        return {"origin": a.get("origin"), "header": a.get("header"),
                "idempotent": bool(a.get("idempotent")), "window": a.get("window")}
    if op == "store.create":
        return {"object": a.get("object"), "name": a.get("name"), "owner": a.get("owner")}
    if op == "object.assign_owners":
        return {"owner": a.get("owner"), "objects": a.get("objects")}
    if op in ("mount.add", "mount.sync"):
        return {"name": a.get("name"), "path": a.get("path"), "owner": a.get("owner")}
    if op in ("pair.open", "session.revoke"):
        return {"peer": a.get("peer")}
    return {}


def lock_state(state: Path):
    """Hold the state directory's lock for the life of the process, or refuse to start."""
    fd = os.open(state / "service.lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise SystemExit(f"another purser service is running on {state}") from None
    return fd


def main(argv=None, vulns=()) -> None:
    ap = argparse.ArgumentParser(description="Run Purser as a standing service.")
    ap.add_argument("--state", type=Path, default=Path.home() / ".purser" / "service")
    ap.add_argument("--remote-host", dest="remote_host")
    ap.add_argument("--remote-port", dest="remote_port", type=int)
    ap.add_argument("--http-timeout", dest="http_timeout", type=float)
    ap.add_argument("--settle-seconds", dest="settle_seconds", type=float,
                    help="how often to settle uncertain effects (default 60; 0: never)")
    ap.add_argument("--health-seconds", dest="health_seconds", type=float,
                    help="how often to check the tools can be reached (default 300; 0: never)")
    ap.add_argument("--smtp-config", dest="smtp_config", type=str,
                    help="deliver mail through a real mail server (a JSON file, mode 600)")
    args = ap.parse_args(argv)
    state = args.state.expanduser().absolute()
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(state, 0o700)
    lock = lock_state(state)
    try:
        Service(state, load_settings(state, args), vulns).run()
    finally:
        os.close(lock)


if __name__ == "__main__":
    sys.exit(main())
