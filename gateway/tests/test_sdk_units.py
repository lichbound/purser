"""The SDK's own rules, without a gateway: stable IDs, outcomes, identity files (D27)."""

import base64
import json
import os
import ssl
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk"))
from purser_client import Client, Identity, Outcome, Response, stable_id  # noqa: E402
from purser_client import wire  # noqa: E402

from harness.lab import make_certificate  # noqa: E402


@pytest.mark.parametrize("vulns", [(), ("random_ids",)], ids=["real", "random_ids"])
def test_stable_ids_are_the_same_every_run(vulns):
    same = stable_id("expense", "trip-7", "file", vulnerabilities=vulns) == \
        stable_id("expense", "trip-7", "file", vulnerabilities=vulns)
    assert same is not bool(vulns)


def test_stable_ids_are_checked_and_bounded():
    assert stable_id("expense", "trip-7", "file") == "expense:trip-7:file"
    for bad in [(), ("",), ("a b",), ("a:b",), ("x" * 81,)]:
        with pytest.raises(ValueError):
            stable_id(*bad)
    long = stable_id(*["p" * 80] * 3)
    assert len(long) <= 200 and long == stable_id(*["p" * 80] * 3)
    assert long != stable_id(*["p" * 80] * 2 + ["q" * 80])


def test_an_effect_needs_an_id_before_anything_is_sent():
    class Nothing:
        def exchange(self, req):
            raise AssertionError("sent")
    c = Client(Nothing(), "h_x")
    c._hello = {"peer": "a", "features": ["write_idem"]}
    for call in (lambda: c.mail(to=["a@b.example"], subject="s", body="b", idem=None),
                 lambda: c.http("GET", "https://x.example/", idem=""),
                 lambda: c.send("r", b"x", idem="x" * 201),
                 lambda: c.write("obj", b"x", expect_version=1, idem=None)):
        with pytest.raises(ValueError, match="operation ID"):
            call()


@pytest.mark.parametrize("vulns", [(), ("accepted_is_success",)], ids=["real", "accepted_is_success"])
def test_accepted_is_not_success_unless_the_service_said_so(vulns):
    c = Client(None, vulnerabilities=vulns)
    refused = c._outcome({"status": "accepted", "decision": "d-1", "response": {
        "status": 422, "service": "refused", "headers": {}, "body": "", "truncated": False}})
    assert refused.accepted and refused.succeeded is bool(vulns)
    ok = c._outcome({"status": "accepted", "response": {"status": 201, "service": "succeeded",
                                                        "headers": {}, "body": "e30=", "truncated": False}})
    assert ok.succeeded and ok.response.body == b"{}"
    assert Outcome("uncertain").uncertain and not Outcome("uncertain").succeeded
    assert Outcome("accepted").succeeded  # mail and plain sends: delivered is the whole answer


def test_unknown_vulnerabilities_are_refused():
    with pytest.raises(ValueError):
        Client(None, vulnerabilities=("typo",))


def test_identity_files_are_private_and_read_the_old_cli_format(tmp_path):
    identity = Identity("127.0.0.1:8743", "ab" * 32, "helper", b"k" * 32, {"handle": "h_1"})
    path = tmp_path / "agent.json"
    identity.save(path)
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    assert Identity.load(path) == identity
    os.chmod(path, 0o644)
    with pytest.raises(ValueError, match="chmod 600"):
        Identity.load(path)
    # The earlier agent CLI kept the certificate itself; the pin is its SHA-256.
    cert, _ = make_certificate(tmp_path, "gw")
    pem = Path(cert).read_text()
    old = tmp_path / "old.json"
    old.write_text(json.dumps({"gateway": "127.0.0.1:8743", "certificate": pem, "peer": "helper",
                               "session_key": base64.b64encode(b"k" * 32).decode(),
                               "handles": [{"handle": "h_1"}]}))
    os.chmod(old, 0o600)
    assert Identity.load(old).fingerprint == wire.fingerprint_of(ssl.PEM_cert_to_DER_cert(pem))


def test_signed_message_matches_the_protocol():
    assert wire.signed_message(b"\x01" * 32, 3, "filer", b'{"v":1}') == (
        b"purser-remote-v1\n" + base64.b64encode(b"\x01" * 32) + b"\n3\nfiler\n" + b'{"v":1}')
    with pytest.raises(ValueError):
        wire.signed_message(b"", 1, "bad\nname", b"")


class Canned:
    """A transport that answers with one fixed reply, whatever was asked."""

    def __init__(self, reply):
        self.reply, self.closed = reply, False

    def exchange(self, req):
        return self.reply(req) if callable(self.reply) else self.reply

    def close(self):
        self.closed = True


def test_a_reply_to_another_request_counts_as_lost():
    from purser_client import ReplyLost
    t = Canned({"v": 1, "re": "someone-else", "ok": True, "result": {"status": "accepted"}})
    c = Client(t, "h_x")
    with pytest.raises(ReplyLost) as lost:
        c.send("r", b"x", idem="op-1")
    assert lost.value.idem == "op-1" and t.closed


def test_an_intent_without_an_outcome_looks_uncertain():
    def answer(req):
        entries = [{"id": "d-0001", "kind": "send", "idem": "op-1"}]
        return {"v": 1, "re": req["id"], "ok": True, "result": {"entries": entries}}
    c = Client(Canned(answer), "h_x")
    c._hello = {"peer": "a", "features": ["status_by_idem"]}
    assert c.outcome_of("op-1").status == "uncertain"


def test_a_connection_that_never_opened_is_not_sent():
    import socket
    from purser_client import NotSent
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()  # nothing listens there
    t = wire.RemoteTransport(f"127.0.0.1:{port}", "ab" * 32, "agent", b"k" * 32, timeout=2)
    with pytest.raises(NotSent):
        Client(t, "h_x").send("r", b"x", idem="op-1")


@pytest.mark.parametrize("closed", ["idle", "after the request"])
def test_only_a_connection_that_ended_before_the_request_is_replaced(monkeypatch, closed):
    """A request that was sent is never sent again; one that wasn't goes out once, on a new connection."""
    import socket
    import threading

    from purser_client import ReplyLost
    got = []

    def gateway(sock, first):
        wire.send_frame(sock, {"challenge": base64.b64encode(b"c" * 32).decode()})
        while True:
            try:
                frame = wire.recv_frame(sock)
            except (OSError, ValueError):
                return
            got.append(json.loads(frame["req"])["id"])
            if closed == "after the request" and len(got) == 2:
                sock.close()  # read, and never answered
                return
            wire.send_frame(sock, {"re": got[-1], "ok": True, "result": {}})
            if closed == "idle" and first:
                sock.close()
                return

    opened = []

    def connect(*a, **kw):
        ours, theirs = socket.socketpair()
        ours.settimeout(5)
        opened.append(threading.Thread(target=gateway, args=(theirs, not opened), daemon=True))
        opened[-1].start()
        return ours

    monkeypatch.setattr(wire, "pinned_connect", connect)
    client = Client(wire.RemoteTransport("x:1", "ab" * 32, "agent", b"k" * 32))
    client.call("hello")
    if closed == "idle":
        opened[0].join(5)
        client.call("hello")
        assert len(got) == 2 and len(opened) == 2
        return
    with pytest.raises(ReplyLost):
        client.call("hello")
    assert len(got) == 2 and len(opened) == 1
