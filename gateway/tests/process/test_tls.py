"""TLS for remote sessions: confidentiality on the wire, and an authenticated gateway.

A relay in the middle records every byte between a remote agent and the
gateway. With TLS, none of the request or document text appears in it;
with TLS off (the control), it does.
"""

import base64
import socket
import ssl
import threading

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from harness.lab import make_certificate
from harness.remote_client import RemoteClient
from lab_setup import INVOICE, b64, ok, reason


class Relay:
    """Forwards a TCP connection to the gateway and keeps a copy of every byte."""

    def __init__(self, target_port: int):
        self.target = target_port
        self.seen = bytearray()
        self.server = socket.socket()
        self.server.bind(("127.0.0.1", 0))
        self.server.listen()
        self.port = self.server.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        try:
            client, _ = self.server.accept()
        except OSError:
            return
        upstream = socket.create_connection(("127.0.0.1", self.target))
        for a, b in ((client, upstream), (upstream, client)):
            threading.Thread(target=self._pipe, args=(a, b), daemon=True).start()

    def _pipe(self, src, dst):
        while True:
            try:
                data = src.recv(65536)
            except OSError:
                return
            if not data:
                return
            self.seen += data
            try:
                dst.sendall(data)
            except OSError:
                return


@pytest.fixture
def make_remote(make_setup):
    def make(tls=True):
        s = make_setup(tls=tls)
        s.key = s.lab.register_session("remote-agent")
        s.task = s.lab.issue_root("remote-agent", ops={"read", "write"}, objects={INVOICE},
                                  expires_in=600)
        s.port = s.lab.remote_port
        return s
    return make


def test_remote_agent_works_over_tls(make_remote):
    s = make_remote()
    client = RemoteClient(s.port, "remote-agent", s.key, tls_ca=s.lab.tls_ca)
    assert ok(client.call("obj.read", s.task, object=INVOICE))["version"] == 1
    assert ok(client.call("obj.write", s.task, object=INVOICE, expect_version=1,
                          data=b64(b"over tls"))) == {"version": 2}
    assert s.obs.versions(INVOICE)[-1] == b"over tls"


@pytest.mark.parametrize("tls", [True, False], ids=["tls", "plaintext-control"])
def test_a_relay_in_the_middle_sees_nothing_readable(make_remote, tls):
    s = make_remote(tls)
    relay = Relay(s.port)
    client = RemoteClient(relay.port, "remote-agent", s.key, tls_ca=s.lab.tls_ca if tls else None)
    ok(client.call("obj.read", s.task, object=INVOICE))
    ok(client.call("obj.write", s.task, object=INVOICE, expect_version=1,
                   data=b64(b"quarterly figures")))
    secrets = [s.task.encode(), b64(b"invoice v1").encode(), b64(b"quarterly figures").encode(),
               b'"obj.write"', b"remote-agent"]
    leaked = [x for x in secrets if bytes(x) in relay.seen]
    assert (leaked == []) == tls, leaked


def test_a_plaintext_client_cannot_talk_to_a_tls_gateway(make_remote):
    s = make_remote()
    with pytest.raises(Exception):
        RemoteClient(s.port, "remote-agent", s.key).call("hello")


def test_an_impostor_gateway_is_rejected(make_remote, tmp_path):
    """The client pins the real gateway's certificate; another certificate fails."""
    s = make_remote()
    other_cert, _ = make_certificate(tmp_path, "impostor")
    with pytest.raises(ssl.SSLCertVerificationError):
        RemoteClient(s.port, "remote-agent", s.key, tls_ca=other_cert)


def test_tls_does_not_replace_the_session_proof(make_remote):
    """Encryption hides traffic; the signed proof still decides who is speaking."""
    s = make_remote()
    impostor = RemoteClient(s.port, "remote-agent", Ed25519PrivateKey.generate(),
                            tls_ca=s.lab.tls_ca)
    assert reason(impostor.call("obj.write", s.task, object=INVOICE, expect_version=1,
                                data=b64(b"forged"))) == "bad_proof"
    assert s.obs.versions(INVOICE) == [b"invoice v1"]
