"""The real gateway is a subprocess target; no gateway module is imported."""

import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
from cryptography.x509.oid import NameOID

from bosun.client import WireClient, decode, encode, receive, transmit
from bosun.ledger import Ledger
from bosun.workflow import Report, STEPS, Workflow


def test_bosun_report_against_real_gateway_process(tmp_path):
    gateway = Path(__file__).resolve().parents[2] / "gateway"
    if not (gateway / "purser" / "broker_server.py").exists():
        pytest.skip("sibling gateway is not installed; standalone Bosun tests still apply")
    root = tmp_path / "broker"
    root.mkdir()
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Bosun integration")])
    now = datetime.now(UTC)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=1))
            .sign(key, hashes.SHA256()))
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(Encoding.PEM))
    key_path.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    control, child = socket.socketpair()
    control.settimeout(15)
    process = subprocess.Popen([sys.executable, "-m", "purser.broker_server", "--root", str(root),
        "--control-fd", str(child.fileno()), "--remote", "--clock", "real", "--tls-cert", str(cert_path),
        "--tls-key", str(key_path)], cwd=gateway, pass_fds=(child.fileno(),),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    child.close()
    clients, ledger, receiver = [], None, None
    serial = 0

    def command(op, fd=None, **args):
        nonlocal serial
        serial += 1
        transmit(control, {"id": str(serial), "op": op, "args": args})
        if fd is not None:
            socket.send_fds(control, [b"F"], [fd])
        reply = receive(control)
        assert reply.get("ok"), reply
        return reply["result"]

    receiver_log = tmp_path / "receiver.jsonl"
    observed = []

    def accept_mail():
        try:
            while True:
                message = receive(receiver)
                if "query" in message:
                    transmit(receiver, {"idem": message["query"],
                                        "arrived": any(m["idem"] == message["query"] for m in observed)})
                else:
                    with receiver_log.open("a", encoding="utf-8") as stream:
                        stream.write(json.dumps(message) + "\n")
                        stream.flush()
                        os.fsync(stream.fileno())
                    observed.append(message)
                    transmit(receiver, {"idem": message["idem"], "ok": True})
        except (OSError, ConnectionError):
            pass

    try:
        port = command("remote.port")["port"]
        receiving, receiver = socket.socketpair()
        command("receiver.attach", fd=receiving.fileno())
        receiving.close()
        thread = threading.Thread(target=accept_mail, daemon=True)
        thread.start()
        for object, data in {"input-a": b"first input", "input-b": b"second input",
                             "draft-a": b"", "draft-b": b"", "report": b""}.items():
            command("store.create", object=object, data=encode(data))
        pin = hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest()
        by_peer = {}
        for peer in ("coordinator", *STEPS):
            private = ed25519.Ed25519PrivateKey.generate()
            command("session.register", peer=peer,
                    public_key=encode(private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)))
            client = WireClient(f"127.0.0.1:{port}", pin, peer,
                                private.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()))
            clients.append(client)
            by_peer[peer] = client
        parent = command("issue_root", holder="coordinator", ops=["derive", "read", "write", "send"],
                         objects=["input-a", "input-b", "draft-a", "draft-b", "report"],
                         recipients=["accountant@example.test"], expires_in=1200,
                         pools={"bosun-integration": 1})["handle"]
        ledger = Ledger(tmp_path / "bosun.sqlite")
        workflow = Workflow(ledger, by_peer["coordinator"], {r: by_peer[r] for r in STEPS})
        workflow.create("real-test", Report(parent))
        assert workflow.advance("real-test")["state"] == "complete"
        assert workflow.advance("real-test")["state"] == "complete"
        records = [json.loads(line) for line in receiver_log.read_text().splitlines()]
        assert len(records) == 1
        assert records[0]["recipients"] == ["accountant@example.test"]
        report = (root / "store" / "objects" / "report" / "2.data").read_bytes()
        assert report == b"# Analyst A\nFIRST INPUT\n# Analyst B\nSECOND INPUT"
        assert len(list((root / "store" / "objects" / "input-a").glob("*.data"))) == 1
        assert command("pool", pool="bosun-integration") == {"limit": 1, "reserved": 0, "spent": 1}
        assert workflow.stop("real-test")["state"] == "stopped"
    finally:
        for client in clients:
            client.close()
        if ledger:
            ledger.close()
        if process.poll() is None:
            try:
                command("shutdown")
            except (OSError, ConnectionError):
                pass
        control.close()
        if receiver:
            receiver.close()
        try:
            stdout, stderr = process.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            # This is only the gateway subprocess created by this test.
            process.terminate()
            stdout, stderr = process.communicate(timeout=5)
        assert process.returncode == 0, stderr.decode(errors="replace")
