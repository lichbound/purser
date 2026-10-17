"""Independent TLS listener; imports no gateway implementation."""

import base64
import hashlib
import json
import os
import socket
import ssl
import struct
import threading
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from cryptography.x509.oid import NameOID

from bosun.client import MAX_FRAME, Features, PurserError, ReplyLost, WireClient, decode, encode, receive, transmit
from bosun.demo import setup


@pytest.fixture
def tls_lab(tmp_path):
    service, _, _, report, _ = setup()
    signing = {peer: ed25519.Ed25519PrivateKey.generate() for peer in service.peers}
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Bosun test")])
    now = datetime.now(UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(hours=1)).sign(key, hashes.SHA256()))
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(Encoding.PEM))
    key_path.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(cert_path, key_path)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    listener.settimeout(0.1)
    address = f"127.0.0.1:{listener.getsockname()[1]}"
    fingerprint = hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest()
    stop, connected, threads, errors, proofs = threading.Event(), [], [], [], []
    public_keys = {peer: private.public_key() for peer, private in signing.items()}

    def serve(raw):
        try:
            conn = context.wrap_socket(raw, server_side=True)
            connected.append(conn)
            challenge = os.urandom(32)
            transmit(conn, {"challenge": encode(challenge)})
            prior, bound = 0, None
            while not stop.is_set():
                frame = receive(conn)
                if "enroll" in frame:
                    enrollment = frame["enroll"]
                    worker, handle = service.redeem(enrollment["code"])
                    public_keys[worker.peer] = ed25519.Ed25519PublicKey.from_public_bytes(decode(enrollment["session_key"]))
                    if getattr(service, "drop_enrollment_reply", False):
                        service.drop_enrollment_reply = False
                        conn.close()
                        return
                    transmit(conn, {"enrolled": worker.peer, "handle": handle})
                    return
                text, proof = frame["req"], frame["proof"]
                peer, seq = proof["peer"], proof["seq"]
                if peer not in public_keys:
                    transmit(conn, {"v": 1, "re": None, "ok": False,
                                    "error": {"code": "denied", "reason": "unknown_session"}})
                    continue
                assert bound in (None, peer) and seq > prior
                message = (b"purser-remote-v1\n" + base64.b64encode(challenge) + b"\n"
                           + str(seq).encode() + b"\n" + peer.encode() + b"\n" + text.encode())
                public_keys[peer].verify(decode(proof["sig"]), message)
                prior, bound = seq, peer
                request = json.loads(text)
                proofs.append((peer, seq, text))
                try:
                    result = service.call(peer, request["op"], request["handle"], request["args"])
                except PurserError as exc:
                    transmit(conn, {"v": 1, "re": request["id"], "ok": False,
                                    "error": {"code": exc.code, "reason": exc.reason}})
                else:
                    transmit(conn, {"v": 1, "re": request["id"], "ok": True, "result": result})
        except (OSError, ConnectionError):
            pass
        except BaseException as exc:
            errors.append(exc)
        finally:
            raw.close()

    def accept():
        while not stop.is_set():
            try:
                raw, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            thread = threading.Thread(target=serve, args=(raw,), daemon=True)
            threads.append(thread)
            thread.start()

    accept_thread = threading.Thread(target=accept, daemon=True)
    accept_thread.start()
    clients = []

    def client(peer="coordinator", pin=fingerprint):
        private = signing[peer].private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        instance = WireClient(address, pin, peer, private)
        clients.append(instance)
        return instance

    yield service, report, client, proofs
    stop.set()
    for instance in clients:
        instance.close()
    listener.close()
    for conn in connected:
        conn.close()
    accept_thread.join(1)
    for thread in threads:
        thread.join(1)
    assert not errors


def test_bosun_tls_signed_calls_and_reconnect(tls_lab):
    service, report, client, proofs = tls_lab
    wire = client()
    assert wire.read(report.parent, "input-a", 1)["version"] == 1
    assert wire.describe(report.parent)["sends_left"] == 5
    with pytest.raises(PurserError, match="out_of_scope"):
        wire.read(report.parent, "unknown", 1)
    wire.close()
    assert wire.read(report.parent, "input-b", 1)["version"] == 1
    assert len(proofs) == 4
    assert [p[1] for p in proofs] == [1, 2, 3, 1]


def test_bosun_wrong_certificate_pin_sends_no_request(tls_lab):
    service, report, client, proofs = tls_lab
    with pytest.raises(ReplyLost):
        client(pin="0" * 64).read(report.parent, "input-a", 1)
    assert not proofs
    assert not service.calls or all(c["op"] == "handle.derive" for c in service.calls)


def test_bosun_wire_never_substitutes_peer_identity(tls_lab):
    _, report, client, _ = tls_lab
    with pytest.raises(PurserError, match="wrong_peer"):
        client("analyst_a").read(report.parent, "input-a", 1)


def test_bosun_wire_signed_mail_replay(tls_lab):
    service, report, client, _ = tls_lab
    wire = client()
    args = {"to": [report.recipient], "subject": "report", "body": "checked", "idem": "wire-test"}
    assert wire.mail(report.parent, **args)["status"] == "accepted"
    wire.close()
    assert wire.mail(report.parent, **args)["status"] == "accepted"
    assert len(service.deliveries) == 1


def test_bosun_worker_enrolls_with_its_own_key_over_tls(tls_lab):
    service, report, client, proofs = tls_lab
    coordinator = client()
    invitation = coordinator.invite(report.parent, name="remote-test", ops=["read"],
                                      objects=["input-a"], expires_in=60)
    worker, grant = WireClient.enroll(coordinator.address, coordinator.fingerprint, invitation["code"])
    try:
        assert worker.peer == "remote-test"
        assert worker.read(grant["handle"], "input-a", 1)["version"] == 1
        with pytest.raises(PurserError, match="out_of_scope"):
            worker.read(grant["handle"], "input-b", 1)
    finally:
        worker.close()
    assert any(peer == "remote-test" for peer, _, _ in proofs)


def test_bosun_frame_limits_and_truncation():
    class Incoming:
        def __init__(self, data):
            self.data = data

        def recv(self, length):
            result, self.data = self.data[:length], self.data[length:]
            return result

    with pytest.raises(ValueError, match="length"):
        receive(Incoming(struct.pack(">I", MAX_FRAME + 1)))
    with pytest.raises(ReplyLost):
        receive(Incoming(struct.pack(">I", 12) + b"{}"))


def test_bosun_upcoming_fields_are_explicit(tls_lab):
    _, report, client, _ = tls_lab
    from bosun.client import Unsupported
    with pytest.raises(Unsupported):
        client().derive(report.parent, **{"for": "analyst_a", "ops": ["read"],
                                          "objects": ["input-a"], "pins": {"input-a": 1}, "expires_in": 10})
    with pytest.raises(Unsupported):
        client().write(report.parent, "draft-a", 1, encode(b"x"), "unsupported")


def test_bosun_worker_recovers_its_own_lost_enrollment_reply(tls_lab, tmp_path, monkeypatch):
    from pathlib import Path
    from bosun.transport import start_worker
    from bosun.recovery import RecoveryRequired
    service, report, client, _ = tls_lab
    coordinator = client()
    invitation = coordinator.invite(report.parent, name="lost-enrollment", ops=[], expires_in=60)
    state = tmp_path / "worker-identity"
    monkeypatch.setenv("BOSUN_TEST_OPERATOR_CREDENTIAL", "must-stay-with-operator")
    service.drop_enrollment_reply = True
    with pytest.raises(ReplyLost):
        start_worker(state, coordinator.address, coordinator.fingerprint, invitation["peer"], invitation["code"])
    saved = json.loads((state / "identity.json").read_text())
    assert saved["pending"]
    worker = start_worker(state, coordinator.address, coordinator.fingerprint, invitation["peer"], invitation["code"])
    try:
        assert worker.peer == invitation["peer"]
        after = json.loads((state / "identity.json").read_text())
        assert after["key"] == saved["key"]
        assert not after["pending"] and after["code"] is None
        assert (state / "identity.json").stat().st_mode & 0o777 == 0o600
        command_line = Path(f"/proc/{worker.process.pid}/cmdline").read_bytes()
        assert invitation["code"].encode() not in command_line
        assert saved["key"].encode() not in command_line
        environment = Path(f"/proc/{worker.process.pid}/environ").read_bytes()
        assert b"must-stay-with-operator" not in environment
        with pytest.raises(RecoveryRequired, match="unsupported worker operation"):
            worker.call("approval.decide", "no-authority", {})
    finally:
        worker.close()
