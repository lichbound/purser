"""Pairing a person's own device, and deciding with its passkey, over TLS.

The device here is the real helper that runs on the person's Mac
(device/purser_person.py), with a software passkey standing in for Touch
ID. Its pages are driven directly instead of through a browser.
"""

import base64
import socket
import ssl
import sys
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from harness.soft_passkey import SoftPasskey
from lab_setup import INVOICE, b64, ok, reason
from purser.wire import recv_frame, send_frame

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "device"))
import purser_person  # noqa: E402

BOSS = "boss@firm.example"
ACCT = "acct@firm.example"


@pytest.fixture
def gateway(make_setup):
    s = make_setup(tls=True)
    s.port = s.lab.remote_port
    s.cert_pem = s.lab.tls_ca.read_text()
    s.matt = s.lab.issue_root("matt", ops={"read", "send", "derive"}, objects={INVOICE},
                              recipients={BOSS, ACCT}, expires_in=3600, pools={"policy:matt": 5})
    return s


def open_window(s, **kw):
    return s.lab.control("pair.open", peer="matt", **kw)


def pair_raw(s, code, passkey=None, **override):
    """Send one pair frame on a fresh TLS connection; return the reply."""
    passkey = passkey or SoftPasskey()
    session = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw,
                                                                     PublicFormat.Raw)
    frame = {"code": code, "session_key": b64(session), "credential_id": passkey.credential_id,
             "public_key": b64(passkey.public_key_spki), "rp_id": "localhost",
             "origin": "http://localhost:8790"}
    frame.update(override)
    sock = purser_person.connect("127.0.0.1", s.port, s.cert_pem)
    try:
        recv_frame(sock)
        send_frame(sock, {"pair": frame})
        return recv_frame(sock)
    finally:
        sock.close()


def wrong(code: str) -> str:
    """A different, well-formed code."""
    return ("B" if code[0] != "B" else "C") + code[1:]


def paired_device(s, passkey):
    code = open_window(s)["code"]
    device = purser_person.Device()
    device.post("/enrolled", {"credential_id": passkey.credential_id,
                              "public_key": b64(passkey.public_key_spki)})
    device.pair(f"127.0.0.1:{s.port}", code, s.cert_pem, "Matt", timeout=1)
    return device


def worker_asks(s, device):
    """Matt delegates to an agent; the agent asks to mail the boss."""
    gw = device.gateway
    agent = ok(gw.call("handle.derive", gw.handle, **{"for": "worker"}, ops=["read", "send"],
                       objects=[INVOICE], recipients=[ACCT], expires_in=600))["handle"]
    f = s.p["worker"].frame("approval.request", agent)
    f["args"] = {"op": "mail.send", "args": {"to": [BOSS], "subject": "Invoice 4471",
                                             "body": "Summary attached."}}
    return agent, ok(s.p["worker"].send_frame(f))["approval"]


def decide_on_device(device, passkey, aid, approve=True, **bad):
    """What the page does: show, get the challenge, sign it, post the decision."""
    status, shown = device.get("/approval", {"id": aid})
    assert status == 200
    _, c = device.get("/challenge", {"id": aid, "approve": "true" if approve else "false"})
    challenge = base64.urlsafe_b64decode(c["challenge"] + "==")
    assertion = SoftPasskey.to_wire(passkey.assert_(challenge, **bad))
    return device.post("/decide", {"id": aid, "approve": approve, **assertion})[1]


def test_a_paired_device_approves_with_its_passkey(gateway):
    s, passkey = gateway, SoftPasskey()
    device = paired_device(s, passkey)
    assert device.state["peer"] == "matt"
    assert [h["handle"] for h in device.state["handles"]] == [s.matt]
    agent, aid = worker_asks(s, device)

    _, listing = device.get("/pending", {})
    assert [p["approval"] for p in listing["pending"]] == [aid]
    assert listing["pending"][0]["requested_by"] == ["matt", "worker"]
    assert "Approve sending this email?" in device.get("/approval", {"id": aid})[1]["display"]

    assert decide_on_device(device, passkey, aid) == {"ok": True, "message": "Done: approved."}
    r = s.p["worker"].call("mail.send", agent, idem="m-1", approval=aid, to=[BOSS],
                           subject="Invoice 4471", body="Summary attached.")
    assert ok(r)["status"] == "accepted"
    assert [m["recipients"] for m in s.obs.mail()] == [[BOSS]]
    assert device.get("/pending", {})[1]["pending"] == []


def test_a_device_paired_earlier_finds_work_under_a_newer_root(gateway):
    # Its saved state names only the root that was live at pairing (W12(e)).
    s, passkey = gateway, SoftPasskey()
    device = paired_device(s, passkey)
    newer = s.lab.issue_root("matt", ops={"send", "derive"}, objects=set(), recipients={BOSS, ACCT},
                             expires_in=3600, pools={"policy:newer": 5})
    assert [h["handle"] for h in device.state["handles"]] == [s.matt]
    agent = ok(device.gateway.call("handle.derive", newer, **{"for": "worker"}, ops=["send"],
                                   recipients=[ACCT], expires_in=600))["handle"]

    def ask(subject):
        f = s.p["worker"].frame("approval.request", agent)
        f["args"] = {"op": "mail.send", "args": {"to": [BOSS], "subject": subject, "body": "x"}}
        return ok(s.p["worker"].send_frame(f))["approval"]

    first = ask("listed")
    assert [p["approval"] for p in device.get("/pending", {})[1]["pending"]] == [first]
    assert decide_on_device(device, passkey, first)["ok"]
    second = ask("opened without the list")
    assert decide_on_device(device, passkey, second)["ok"]
    # The root from pairing ends: the device drops it, and still decides under the newer one.
    ok(device.gateway.call("handle.revoke", s.matt))
    third = ask("after the first root ended")
    assert [p["approval"] for p in device.get("/pending", {})[1]["pending"]] == [third]
    assert [h["handle"] for h in device.state["handles"]] == [newer] and device.gateway.handle == newer
    assert decide_on_device(device, passkey, third)["ok"]


def test_a_decline_is_signed_too(gateway):
    s, passkey = gateway, SoftPasskey()
    device = paired_device(s, passkey)
    agent, aid = worker_asks(s, device)
    assert decide_on_device(device, passkey, aid, approve=False)["message"] == "Done: declined."
    r = s.p["worker"].call("mail.send", agent, idem="m-1", approval=aid, to=[BOSS],
                           subject="Invoice 4471", body="Summary attached.")
    assert not r["ok"]
    assert s.obs.mail() == []


@pytest.mark.parametrize("bad", [dict(user_verified=False), dict(origin="http://evil.example")],
                         ids=["no-fingerprint", "other-origin"])
def test_a_weak_assertion_is_refused_over_the_wire(gateway, bad):
    s, passkey = gateway, SoftPasskey()
    device = paired_device(s, passkey)
    _, aid = worker_asks(s, device)
    assert decide_on_device(device, passkey, aid, **bad) == {
        "ok": False, "message": "Refused: bad_signature"}
    assert len(device.get("/pending", {})[1]["pending"]) == 1


def test_the_device_is_paired_with_the_session_key_it_made(gateway):
    """Pairing registers the device's session key: another key can't speak as matt."""
    s = gateway
    paired_device(s, SoftPasskey())
    from harness.remote_client import RemoteClient
    other = RemoteClient(s.port, "matt", Ed25519PrivateKey.generate(), tls_ca=s.lab.tls_ca)
    assert reason(other.call("approval.pending", s.matt)) == "bad_proof"


def test_wrong_codes_are_refused_and_the_right_one_still_works(gateway):
    s = gateway
    code = open_window(s)["code"]
    assert pair_raw(s, wrong(code))["error"]["reason"] == "wrong_code"
    assert "paired" in pair_raw(s, code.lower())  # case and the dash don't matter


def test_five_wrong_codes_close_the_window(gateway):
    s = gateway
    code = open_window(s)["code"]
    for _ in range(5):
        assert pair_raw(s, wrong(code))["error"]["reason"] == "wrong_code"
    assert pair_raw(s, code)["error"]["reason"] == "no_pairing_window"


def test_a_code_works_once(gateway):
    s = gateway
    code = open_window(s)["code"]
    assert "paired" in pair_raw(s, code)
    assert pair_raw(s, code)["error"]["reason"] == "no_pairing_window"


def test_a_code_expires(gateway):
    s = gateway
    code = open_window(s, seconds=0.5)["code"]
    time.sleep(0.8)
    assert pair_raw(s, code)["error"]["reason"] == "no_pairing_window"


def test_no_window_no_pairing(gateway):
    assert pair_raw(gateway, "ABCDE-FGHJK")["error"]["reason"] == "no_pairing_window"


def test_a_new_window_replaces_the_old_code(gateway):
    s = gateway
    first = open_window(s)["code"]
    second = open_window(s)["code"]
    assert pair_raw(s, first)["error"]["reason"] in ("wrong_code", "no_pairing_window")
    assert "paired" in pair_raw(s, second)


@pytest.mark.parametrize("override", [
    dict(rp_id="evil.example"), dict(origin="https://evil.example"),
    dict(session_key=b64(b"short")), dict(public_key="not base64!"),
], ids=["other-site", "other-origin", "short-session-key", "unreadable-key"])
def test_a_pairing_for_another_site_or_with_bad_keys_is_refused(gateway, override):
    s = gateway
    code = open_window(s)["code"]
    r = pair_raw(s, code, **override)
    assert "paired" not in r and r["error"]["code"] == "malformed"
    assert "paired" in pair_raw(s, code)  # a malformed frame doesn't use up the code


def test_the_window_shows_the_certificate_fingerprint(gateway):
    s = gateway
    fingerprint = open_window(s)["certificate_sha256"]
    pem, seen = purser_person.fetch_certificate(f"127.0.0.1:{s.port}")
    assert seen == fingerprint
    assert pem.strip() == s.cert_pem.strip()


def test_the_device_refuses_an_impostor_gateway(gateway, tmp_path):
    from harness.lab import make_certificate
    other, _ = make_certificate(tmp_path, "impostor")
    with pytest.raises(ssl.SSLCertVerificationError):
        purser_person.connect("127.0.0.1", gateway.port, other.read_text())


def test_the_pages_are_served_only_on_localhost(gateway):
    s, passkey = gateway, SoftPasskey()
    device = paired_device(s, passkey)
    device.port = 0
    server = device.serve()
    try:
        host, port = server.server_address
        assert host == "127.0.0.1"
        with socket.create_connection(("127.0.0.1", port), timeout=5) as c:
            c.sendall(f"GET /pending HTTP/1.0\r\nHost: localhost:{port}\r\n\r\n".encode())
            data = b""
            while chunk := c.recv(65536):
                data += chunk
        assert b"200 OK" in data.split(b"\r\n")[0] and b'"person": "matt"' in data
    finally:
        server.shutdown()
