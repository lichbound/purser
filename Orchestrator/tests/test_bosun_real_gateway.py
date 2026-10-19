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

from bosun.client import Features, Operations, PurserError, ReplyLost, WireClient, decode, encode, receive, transmit
from bosun.ledger import Ledger
from bosun.recovery import RecoveryRequired
from bosun.transport import launch_workers
from bosun.workflow import Report, STEPS, Workflow


@pytest.fixture(params=["baseline", "all_features", "person_approval"])
def real_gateway(tmp_path, request):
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
    entry = [sys.executable, "-m", "purser.broker_server"]
    if request.param == "baseline":
        entry += ["--advertise", "none"]
    process = subprocess.Popen([*entry, "--root", str(root),
        "--control-fd", str(child.fileno()), "--remote", "--clock", "real", "--tls-cert", str(cert_path),
        "--tls-key", str(key_path)], cwd=gateway, pass_fds=(child.fileno(),),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    child.close()
    clients, workers, receiver = [], {}, None
    serial, events = 0, []

    def command(op, fd=None, **args):
        nonlocal serial
        serial += 1
        transmit(control, {"id": str(serial), "op": op, "args": args})
        if fd is not None:
            socket.send_fds(control, [b"F"], [fd])
        reply = receive(control)
        while "event" in reply:
            events.append(reply)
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
        for peer in ("coordinator", "person"):
            private = ed25519.Ed25519PrivateKey.generate()
            command("human.register" if peer == "person" else "session.register", peer=peer,
                    public_key=encode(private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)))
            if peer == "person":
                local, attached = socket.socketpair()
                command("peer.attach", fd=attached.fileno(), peer=peer)
                attached.close()
                client = PersonSurface(local)
            else:
                client = WireClient(f"127.0.0.1:{port}", pin, peer,
                                    private.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()))
            clients.append(client)
            by_peer[peer] = client
            if peer == "person":
                person_key = private
        person_root = command("issue_root", holder="person", ops=["derive", "read", "write", "send"],
                         objects=["input-a", "input-b", "draft-a", "draft-b", "report"],
                         recipients=["accountant@example.test", "other@example.test"], expires_in=1200,
                         pools={"bosun-integration": 5})["handle"]
        parent = by_peer["person"].derive(person_root, **{"for": "coordinator",
            "ops": ["derive", "read", "write", "send"], "objects": ["input-a", "input-b", "draft-a", "draft-b", "report"],
            "recipients": ["accountant@example.test"], "expires_in": 1100})["handle"]
        yield {"profile": request.param, "command": command, "root": root, "clients": by_peer,
               "parent": parent, "person_root": person_root, "person_key": person_key,
               "receiver_log": receiver_log, "workers": workers, "control": control, "events": events}
    finally:
        for worker in workers.values():
            worker.close()
        for client in clients:
            client.close()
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


def test_bosun_report_against_real_gateway_process(tmp_path, real_gateway):
    lab = real_gateway
    ledger = Ledger(tmp_path / "coordinator" / "bosun.sqlite")
    coordinator = lab["clients"]["coordinator"]
    try:
        if lab["profile"] == "all_features":
            original = coordinator.call

            def lose_invite(op, handle, args):
                reply = original(op, handle, args)
                if op == "agent.invite":
                    raise ReplyLost("test discards an acted invitation reply")
                return reply

            coordinator.call = lose_invite
            with pytest.raises(RecoveryRequired):
                launch_workers(ledger, coordinator, "real-test", lab["parent"], tmp_path / "workers")
            del coordinator.call
        workers = launch_workers(ledger, coordinator, "real-test", lab["parent"], tmp_path / "workers")
        lab["workers"].update(workers)
        workflow = Workflow(ledger, coordinator, workers)
        assert bool(coordinator.features.command_idem) == (lab["profile"] != "baseline")
        recipient = "other@example.test" if lab["profile"] == "person_approval" else "accountant@example.test"
        workflow.create("real-test", Report(lab["parent"], recipient=recipient))
        if lab["profile"] == "all_features":
            class Crash(BaseException):
                pass

            def checkpoint(point, row):
                if point == "reply" and row["method"] == "compute":
                    raise Crash()

            workflow.commands.checkpoint = checkpoint
            with pytest.raises(Crash):
                workflow.advance("real-test")
            assert (lab["root"] / "store" / "objects" / "draft-a" / "2.data").exists()
            for proxy in workers.values():
                proxy.close()
            workers = launch_workers(ledger, coordinator, "real-test", lab["parent"], tmp_path / "workers")
            lab["workers"].clear()
            lab["workers"].update(workers)
            workflow = Workflow(ledger, coordinator, workers)
            original_send = workers["sender"].call

            def lose_mail(op, handle, args):
                reply = original_send(op, handle, args)
                if op == "mail.send":
                    raise ReplyLost("test discards the real receiver-confirmed send reply")
                return reply

            workers["sender"].call = lose_mail
        result = workflow.advance("real-test")
        if lab["profile"] == "all_features":
            assert result["state"] == "paused"
            del workers["sender"].call
            root = ledger.one("SELECT handle FROM runs")["handle"]
            coordinator.revoke(root)
            # Status by operation ID remains available after revocation; it
            # must settle this exact mail without another send.
            result = workflow.advance("real-test")
        if lab["profile"] == "person_approval":
            assert result["state"] == "paused"
            aid = ledger.one("SELECT approval FROM steps WHERE name='sender'")["approval"]
            assert not lab["receiver_log"].exists()
            assert workflow.advance("real-test")["state"] == "paused"
            person = lab["clients"]["person"]

            def approve(approval):
                shown = person.call("approval.show", lab["person_root"], {"approval": approval})
                display_sha = hashlib.sha256(shown["display"].encode()).hexdigest()
                message = b"purser-approval-v1\n" + json.dumps([approval, shown["op"], shown["fingerprint"],
                    display_sha, "approve"], separators=(",", ":")).encode()
                signature = encode(lab["person_key"].sign(message))
                return person.call("approval.decide", lab["person_root"], {"approval": approval,
                    "approve": True, "display_sha256": display_sha, "signature": signature})

            approve(aid)
            assert workflow.advance("real-test")["state"] == "complete"
            handle = json.loads(ledger.one("SELECT handles FROM attempts WHERE step='sender'")["handles"])["send"]
            sender = workers["sender"]
            # Independent hostile gateway probe, outside coordinator state.
            # The assigned worker now refuses a second logical effect locally.
            with pytest.raises(RecoveryRequired):
                sender.approval_request(handle, "mail.send", {"to": [recipient], "subject": "second", "body": "second"}, idem="second-approval")
            saved = json.loads((tmp_path / "workers" / "sender" / "identity.json").read_text())
            probe = WireClient(saved["address"], saved["pin"], saved["peer"], decode(saved["key"]))
            try:
                probe.negotiate()
                second = probe.approval_request(handle, "mail.send", {"to": [recipient], "subject": "second", "body": "second"}, idem="second-approval")
                assert approve(second["approval"])["status"] == "approved"
                with pytest.raises(PurserError, match="budget_exhausted"):
                    probe.mail(handle, to=[recipient], subject="second", body="second",
                               idem="second-delivery", approval=second["approval"])
                assert probe.approval_status(handle, second["approval"])["status"] == "approved"
            finally:
                probe.close()
            assert sender.approval_status(handle, aid)["status"] == "used"
        else:
            assert result["state"] == "complete"
        assert workflow.advance("real-test")["state"] == "complete"
        records = [json.loads(line) for line in lab["receiver_log"].read_text().splitlines()]
        assert len(records) == 1
        assert records[0]["recipients"] == [recipient]
        report = (lab["root"] / "store" / "objects" / "report" / "2.data").read_bytes()
        assert report == b"# Analyst A\nFIRST INPUT\n# Analyst B\nSECOND INPUT"
        assert all(len(list((lab["root"] / "store" / "objects" / o).glob("*.data"))) == 2
                   for o in ("draft-a", "draft-b", "report"))
        assert len(list((lab["root"] / "store" / "objects" / "input-a").glob("*.data"))) == 1
        assert lab["command"]("pool", pool="bosun-integration") == {"limit": 5, "reserved": 0, "spent": 1}
        assert len(ledger.all("SELECT id FROM outbox WHERE method='compute'")) == 3
        if coordinator.features.command_idem:
            issuance = ledger.one("SELECT * FROM outbox WHERE id='real-test:run:0:derive'")
            command = json.loads(issuance["request"])
            assert coordinator.derive(command["handle"], **command["args"]) == json.loads(issuance["reply"])
            invitation = ledger.one("SELECT reply FROM outbox WHERE method='invite'")
            iid = json.loads(invitation["reply"])["invite"]
            with pytest.raises(PurserError, match="invite_closed"):
                coordinator.invite_reissue(lab["parent"], iid)
        # Observer-only access: the coordinator never opens these state files.
        reachable = reachable_material(workflow)
        runtime_bytes = b"".join(p.read_bytes() for p in (tmp_path / "coordinator").rglob("*") if p.is_file())
        for role, proxy in workers.items():
            saved = json.loads((tmp_path / "workers" / role / "identity.json").read_text())
            raw = decode(saved["key"])
            for secret in (raw, encode(raw).encode(), raw.hex().encode()):
                assert secret not in reachable
                assert secret not in runtime_bytes
            assert not hasattr(proxy, "key")
            if coordinator.features.read_attribution and role != "sender":
                artifact = ledger.one("SELECT * FROM artifacts WHERE step=?", (role,))
                actual = coordinator.read(lab["parent"], artifact["object"], artifact["version"])
                assert actual["written_by"]["peer"] == proxy.peer
        # Proxies can reconnect to the SAME persisted identities without keys
        # ever entering the controller, including after invitation consumption.
        for proxy in workers.values():
            proxy.close()
        workers = launch_workers(ledger, coordinator, "real-test", lab["parent"], tmp_path / "workers")
        lab["workers"].clear()
        lab["workers"].update(workers)
        assert {p.peer for p in workers.values()} == {f"real-test_{r}" for r in STEPS}
        workflow = Workflow(ledger, coordinator, workers)
        assert workflow.stop("real-test")["state"] == "stopped"
    finally:
        ledger.close()


def reachable_material(root):
    """Traverse owned state and callable captures, excluding module globals."""
    import types
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    seen, pending, result = set(), [root], bytearray()
    while pending:
        value = pending.pop()
        if id(value) in seen:
            continue
        seen.add(id(value))
        if isinstance(value, types.ModuleType):
            continue  # e.g. a Thread's closures hold sys, which reaches every module.
        if isinstance(value, bytes):
            result.extend(value)
        elif isinstance(value, str):
            result.extend(value.encode())
        elif isinstance(value, Ed25519PrivateKey):
            result.extend(value.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()))
        elif isinstance(value, dict):
            pending.extend(value.keys())
            pending.extend(value.values())
        elif isinstance(value, (tuple, list, set)):
            pending.extend(value)
        elif isinstance(value, types.MethodType):
            pending.extend((value.__self__, value.__func__))
        elif isinstance(value, types.FunctionType):
            pending.extend(cell.cell_contents for cell in (value.__closure__ or ()))
            pending.extend((value.__defaults__, value.__kwdefaults__, vars(value)))
        elif not isinstance(value, type) and hasattr(value, "__dict__"):
            pending.extend(vars(value).values())
    return bytes(result)


class PersonSurface(Operations):
    """Test device's local connection, separate from all coordinator state."""
    peer = "person"
    features = Features()

    def __init__(self, sock):
        self.sock, self.serial = sock, 0
        sock.settimeout(15)

    def call(self, op, handle, args):
        self.serial += 1
        transmit(self.sock, {"v": 1, "id": str(self.serial), "op": op, "handle": handle, "args": args})
        reply = receive(self.sock)
        assert reply["re"] == str(self.serial)
        if not reply["ok"]:
            raise PurserError(**reply["error"])
        return reply["result"]

    def close(self):
        self.sock.close()
