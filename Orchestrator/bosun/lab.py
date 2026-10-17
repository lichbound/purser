"""Operator-run demo fixture. Starts the real gateway only as a subprocess."""

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from .channel import secret_file
from .client import encode, receive, transmit
from .tls import certificate


class DemoLab:
    def __init__(self, directory, gateway, port=8742):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        config_path = self.directory / "coordinator.json"
        if config_path.exists():
            raise ValueError("choose a fresh lab directory; existing identities are never reset")
        cert, key, pin = certificate(self.directory / "gateway-tls")
        self.control, child = socket.socketpair()
        self.control.settimeout(15)
        self.serial, self.receiver = 0, None
        self.process = subprocess.Popen([sys.executable, "-m", "purser.broker_server", "--root", str(self.directory / "purser"),
            "--control-fd", str(child.fileno()), "--remote", "--remote-host", "0.0.0.0", "--remote-port", str(port),
            "--clock", "real", "--tls-cert", str(cert), "--tls-key", str(key)], cwd=gateway,
            pass_fds=(child.fileno(),), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        child.close()
        try:
            port = self.command("remote.port")["port"]
            receiving, self.receiver = socket.socketpair()
            self.command("receiver.attach", fd=receiving.fileno())
            receiving.close()
            self.thread = threading.Thread(target=self._receive_mail, daemon=True)
            self.thread.start()
            for object, data in {"input-a": b"first input", "input-b": b"second input",
                                 "draft-a": b"", "draft-b": b"", "report": b""}.items():
                self.command("store.create", object=object, data=encode(data))
            coordinator = Ed25519PrivateKey.generate()
            self.command("session.register", peer="coordinator", public_key=encode(coordinator.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)))
            # Fixture person owns the source; its key is never exported to Bosun.
            person_key = Ed25519PrivateKey.generate()
            self.command("human.register", peer="demo-person", public_key=encode(person_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)))
            source = self.command("issue_root", holder="demo-person", ops=["derive", "read", "write", "send"],
                objects=["input-a", "input-b", "draft-a", "draft-b", "report"], recipients=["accountant@example.test"],
                expires_in=3600, pools={"demo-source": 5})["handle"]
            person, attached = socket.socketpair()
            self.command("peer.attach", fd=attached.fileno(), peer="demo-person")
            attached.close()
            try:
                transmit(person, {"v": 1, "id": "setup", "op": "handle.derive", "handle": source,
                    "args": {"for": "coordinator", "ops": ["derive", "read", "write", "send"],
                        "objects": ["input-a", "input-b", "draft-a", "draft-b", "report"],
                        "recipients": ["accountant@example.test"], "expires_in": 3000, "idem": "demo-coordinator"}})
                reply = receive(person)
                if not reply["ok"]:
                    raise RuntimeError("demo delegation refused")
            finally:
                person.close()
            secret_file(config_path, {"address": f"127.0.0.1:{port}", "pin": pin, "peer": "coordinator",
                "key": encode(coordinator.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())),
                "parent": reply["result"]["handle"]})
            self.config_path = config_path
        except BaseException:
            self.close()
            raise

    def command(self, op, fd=None, **args):
        self.serial += 1
        transmit(self.control, {"id": str(self.serial), "op": op, "args": args})
        if fd is not None:
            socket.send_fds(self.control, [b"F"], [fd])
        reply = receive(self.control)
        if not reply.get("ok"):
            raise RuntimeError("demo lab control refused: " + op)
        return reply["result"]

    def _receive_mail(self):
        records = []
        try:
            while True:
                message = receive(self.receiver)
                if "query" in message:
                    transmit(self.receiver, {"idem": message["query"], "arrived": any(m["idem"] == message["query"] for m in records)})
                else:
                    with (self.directory / "receiver.jsonl").open("a", encoding="utf-8", newline="\n") as stream:
                        stream.write(json.dumps(message) + "\n")
                        stream.flush()
                        os.fsync(stream.fileno())
                    records.append(message)
                    transmit(self.receiver, {"idem": message["idem"], "ok": True})
        except (OSError, ConnectionError):
            pass

    def close(self):
        if self.process.poll() is None:
            try:
                self.command("shutdown")
            except (OSError, ConnectionError):
                pass
        self.control.close()
        if self.receiver:
            self.receiver.close()
        try:
            self.process.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.terminate()
            self.process.communicate(timeout=5)
