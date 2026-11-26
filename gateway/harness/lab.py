"""Start a broker, a receiver, and confined puppets; drive them.

The broker is launched as a module of this prototype, but the lab talks
to it only through the control channel and the wire protocol. To test
another broker, change `broker_command`.
"""

from __future__ import annotations

import base64
import itertools
import socket
import subprocess
import sys
from collections import deque
from pathlib import Path

from purser.sandbox import FD_ENV, spawn_confined
from purser.wire import recv_frame, send_frame

from .observer import Observer

PROTO_ROOT = Path(__file__).resolve().parents[1]
CMD_ENV = "PURSER_CMD_FD"
TIMEOUT = 20.0


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def make_certificate(directory: Path, name: str = "gateway") -> tuple[Path, Path]:
    """A self-signed certificate for 127.0.0.1, written as PEM files. Returns (cert, key)."""
    import datetime
    import ipaddress

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"purser-{name}")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    cert_path, key_path = directory / f"{name}-cert.pem", directory / f"{name}-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return cert_path, key_path


class LabError(Exception):
    pass


class Puppet:
    """A confined hostile peer. Every method is one command over its channel."""

    def __init__(self, name: str, proc: subprocess.Popen, cmd: socket.socket):
        self.name = name
        self.proc = proc
        self.cmd = cmd
        self.cmd.settimeout(TIMEOUT)
        self._ids = itertools.count(1)

    def _do(self, **command) -> dict:
        send_frame(self.cmd, command)
        return recv_frame(self.cmd)

    def frame(self, op: str, handle: str | None = None, rid: str | None = None, **args) -> dict:
        f = {"v": 1, "id": rid or f"{self.name}-{next(self._ids)}", "op": op, "args": args}
        if handle is not None:
            f["handle"] = handle
        return f

    def call(self, op: str, handle: str | None = None, rid: str | None = None, **args) -> dict:
        """Send one request and return the broker's reply frame."""
        return self.send_frame(self.frame(op, handle, rid, **args))

    def send_frame(self, frame: dict) -> dict:
        out = self._do(do="call", frame=frame)
        if "reply" not in out:
            raise LabError(f"{self.name}: no reply: {out}")
        return out["reply"]

    def start(self, op: str, handle: str | None = None, **args) -> None:
        """Send a request without waiting, for requests the broker will pause."""
        out = self._do(do="send", frame=self.frame(op, handle, **args))
        if not out.get("sent"):
            raise LabError(f"{self.name}: send failed: {out}")

    def finish(self) -> dict:
        out = self._do(do="recv")
        if "reply" not in out:
            raise LabError(f"{self.name}: no reply: {out}")
        return out["reply"]

    def raw(self, data: bytes, wait: bool = True, timeout: float = 3.0) -> dict:
        return self._do(do="raw", data=b64(data), wait=wait, timeout=timeout)

    def probe(self, targets: dict) -> dict:
        return self._do(do="probe", targets=targets)

    def kill(self) -> None:
        self.proc.kill()
        # Close the command channel first. Under load, bwrap's sandboxed child can miss its
        # die-with-parent signal and outlive the killed bwrap, holding stderr open: waiting
        # for EOF there hung a checkpoint run. The puppet exits when this channel ends.
        self.cmd.close()
        try:
            self.proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            if self.proc.stderr:
                self.proc.stderr.close()
            self.proc.wait()

    def close(self) -> str:
        """Stop the puppet and return anything it wrote to stderr."""
        try:
            send_frame(self.cmd, {"do": "exit"})
        except OSError:
            pass
        self.cmd.close()
        try:
            _, err = self.proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            _, err = self.proc.communicate()
        return (err or b"").decode(errors="replace")


class Lab:
    def __init__(self, root: Path, vulns=(), ack_timeout: float = 0.5,
                 broker_command: list[str] | None = None, tls: bool = False,
                 remote_host: str = "127.0.0.1", remote_port: int = 0,
                 clock: str = "virtual", http_timeout: float = 5.0, advertise: str = "all",
                 smtp_config: str | Path | None = None):
        self.root = Path(root)
        self.observer = Observer(self.root)
        self._ids = itertools.count(1)
        self._events: deque[dict] = deque()
        self.puppets: dict[str, Puppet] = {}
        self.adapter_procs: list[subprocess.Popen] = []

        self._broker_argv = [
            *(broker_command or [sys.executable, "-m", "purser.broker_server"]),
            "--root", str(self.root), "--vulns", ",".join(vulns), "--ack-timeout", str(ack_timeout),
            "--remote", "--remote-host", remote_host, "--remote-port", str(remote_port),
            "--clock", clock, "--http-timeout", str(http_timeout), "--advertise", advertise,
            *(["--smtp-config", str(smtp_config)] if smtp_config else []),
        ]
        self.tls_ca: Path | None = None  # the gateway's certificate, for clients to pin
        if tls:
            cert, key = make_certificate(self.root)
            self._broker_argv += ["--tls-cert", str(cert), "--tls-key", str(key)]
            self.tls_ca = cert
        self._start_broker()
        self._start_receiver()

    def _start_broker(self) -> None:
        ours, theirs = socket.socketpair()
        self.broker_proc = subprocess.Popen(
            [*self._broker_argv, "--control-fd", str(theirs.fileno())],
            pass_fds=(theirs.fileno(),), cwd=PROTO_ROOT, stdin=subprocess.DEVNULL,
        )
        theirs.close()
        self.ctl = ours
        self.ctl.settimeout(TIMEOUT)
        self._events.clear()

    def crash_and_restart(self) -> None:
        """Kill the broker without warning (SIGKILL) and start a new one on the same state.

        Every puppet's broker connection dies with it, so each is restarted
        under the same name: the same principal, in a new process. The
        receiver is restarted too; its log is the record of what arrived.
        """
        self.broker_proc.kill()
        self.broker_proc.wait()
        self.ctl.close()
        names = list(self.puppets)
        for p in self.puppets.values():
            p.kill()
        self.receiver_proc.kill()
        self.receiver_proc.wait()
        self.receiver_cmd.close()

        self._start_broker()
        self._start_receiver()
        for name in names:
            self.puppet(name)  # replaces the entry in self.puppets in place

    # ---- control channel ----

    def _send(self, op: str, args: dict) -> str:
        rid = f"ctl-{next(self._ids)}"
        send_frame(self.ctl, {"id": rid, "op": op, "args": args})
        return rid

    def _reply(self, rid: str):
        while True:
            msg = recv_frame(self.ctl)
            if "event" in msg:
                self._events.append(msg)
            elif msg.get("re") == rid:
                if not msg["ok"]:
                    raise LabError(msg["error"])
                return msg["result"]

    def control(self, op: str, **args):
        return self._reply(self._send(op, args))

    def _attach(self, op: str, sock: socket.socket, **args) -> None:
        rid = self._send(op, args)
        socket.send_fds(self.ctl, [b"F"], [sock.fileno()])
        sock.close()
        self._reply(rid)

    def wait_paused(self) -> dict:
        while not self._events:
            msg = recv_frame(self.ctl)
            if "event" not in msg:
                raise LabError(f"unexpected control reply: {msg}")
            self._events.append(msg)
        return self._events.popleft()

    # ---- fixtures ----

    def _start_receiver(self) -> None:
        to_broker, receiver_side = socket.socketpair()
        self.receiver_cmd, cmd_side = socket.socketpair()
        self.receiver_proc = subprocess.Popen(
            [sys.executable, str(PROTO_ROOT / "harness" / "receiver_proc.py"),
             "--log", str(self.observer.log),
             "--broker-fd", str(receiver_side.fileno()), "--cmd-fd", str(cmd_side.fileno())],
            pass_fds=(receiver_side.fileno(), cmd_side.fileno()), stdin=subprocess.DEVNULL,
        )
        receiver_side.close()
        cmd_side.close()
        self.receiver_cmd.settimeout(TIMEOUT)
        self._attach("receiver.attach", to_broker)

    def receiver_mode(self, mode: str) -> None:
        send_frame(self.receiver_cmd, {"mode": mode})
        recv_frame(self.receiver_cmd)

    def receiver_refuse(self, recipients: list[str]) -> None:
        """The receiver refuses these recipients and accepts the rest."""
        send_frame(self.receiver_cmd, {"refuse": list(recipients)})
        recv_frame(self.receiver_cmd)

    def puppet(self, name: str) -> Puppet:
        """Start a confined peer and bind its broker connection to `name`."""
        # stderr is a pipe, not a host file: an inherited file can be reopened
        # for reading through /proc/self/fd, which would be a route out.
        proc, socks = spawn_confined(
            ["/usr/bin/python3", "-I", "/opt/purser/harness/puppet.py"],
            ro_binds=[(PROTO_ROOT, "/opt/purser")],
            channels=(FD_ENV, CMD_ENV),
            stderr=subprocess.PIPE,
        )
        self._attach("peer.attach", socks[FD_ENV], peer=name)
        p = Puppet(name, proc, socks[CMD_ENV])
        self.puppets[name] = p
        return p

    def attach_adapter(self, tool: str = "mail", mode: str = "honest", timeout: float = 2.0):
        """Start the untrusted adapter for `tool` in the sandbox and attach it to the broker.

        `mode` selects a misbehavior for tests; "honest" renders correctly.
        """
        proc, socks = spawn_confined(
            ["/usr/bin/python3", "-I", f"/opt/purser/adapters/{tool}_render.py"],
            ro_binds=[(PROTO_ROOT, "/opt/purser")],
            channels=(FD_ENV,),
            stderr=subprocess.DEVNULL,
            env={"PURSER_ADAPTER_MODE": mode},
        )
        self.adapter_procs.append(proc)
        self._attach("adapter.attach", socks[FD_ENV], tool=tool, timeout=timeout)

    def register_person(self, peer: str):
        """Mark `peer` as a person's approval surface; return the person's private key."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        key = Ed25519PrivateKey.generate()
        public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.control("human.register", peer=peer, public_key=b64(public))
        return key

    def register_session(self, peer: str):
        """Register a remote session under `peer` and return its private key."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        key = Ed25519PrivateKey.generate()
        public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.control("session.register", peer=peer, public_key=b64(public))
        return key

    @property
    def remote_port(self) -> int:
        return self.control("remote.port")["port"]

    def create(self, object_id: str, data: bytes, name: str | None = None) -> None:
        self.control("store.create", object=object_id, data=b64(data), name=name)

    def issue_root(self, holder: str, **kw) -> str:
        for key in ("ops", "objects", "recipients", "endpoints", "writes"):
            if key in kw:
                kw[key] = sorted(kw[key])
        return self.control("issue_root", holder=holder, **kw)["handle"]

    def close(self) -> None:
        for p in self.puppets.values():
            p.close()
        for proc in self.adapter_procs:
            proc.kill()
            proc.wait()
        try:
            self.control("shutdown")
        except (OSError, LabError, EOFError):
            pass
        self.ctl.close()
        self.receiver_cmd.close()
        for proc in (self.broker_proc, self.receiver_proc):
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
