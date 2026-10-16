"""Inviting a remote agent, across processes and over TLS.

A sandboxed service agent invites a helper; the helper is the real agent
CLI (device/purser_agent.py), enrolling with its own key.
"""

import base64
import json
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from harness.remote_client import RemoteClient
from lab_setup import INVOICE, TAXES, ok, reason
from purser.wire import recv_frame, send_frame

DEVICE = Path(__file__).resolve().parents[2] / "device"
sys.path.insert(0, str(DEVICE))
import purser_agent  # noqa: E402
import purser_person  # noqa: E402


@pytest.fixture
def desk(make_setup):
    s = make_setup(tls=True)
    s.port = s.lab.remote_port
    s.gateway = f"127.0.0.1:{s.port}"
    return s


def invite(s, name="helper", **kw):
    args = dict(name=name, ops=["read"], objects=[INVOICE], expires_in=600)
    args.update(kw)
    return s.p["service"].call("agent.invite", s.service, **args)


def enroll_raw(s, code, key=b"k" * 32):
    sock = purser_person.connect("127.0.0.1", s.port, s.lab.tls_ca.read_text())
    try:
        recv_frame(sock)
        send_frame(sock, {"enroll": {"code": code, "session_key": base64.b64encode(key).decode()}})
        return recv_frame(sock)
    finally:
        sock.close()


def test_a_remote_agent_enrolls_and_works(desk):
    s = desk
    inv = ok(invite(s))
    assert inv["certificate_sha256"]
    state = purser_agent.enroll(s.gateway, inv["code"], inv["certificate_sha256"])
    assert state["peer"] == "helper"
    gw = purser_person.Gateway(state)
    r = ok(gw.call("obj.read", gw.handle, object=INVOICE))
    assert base64.b64decode(r["data"]) == b"invoice v1"
    assert reason(gw.call("obj.read", gw.handle, object=TAXES)) == "out_of_scope"
    # The service can cut its helper off.
    ok(s.p["service"].call("handle.revoke", gw.handle))
    assert reason(gw.call("obj.read", gw.handle, object=INVOICE)) == "revoked"


def test_the_agent_refuses_a_gateway_with_another_certificate(desk):
    s = desk
    inv = ok(invite(s))
    with pytest.raises(RuntimeError, match="certificate"):
        purser_agent.enroll(s.gateway, inv["code"], "00" * 32)
    assert "enrolled" in enroll_raw(s, inv["code"])  # the code wasn't used up


def test_a_seen_code_is_useless_once_redeemed(desk):
    s = desk
    inv = ok(invite(s))
    state = purser_agent.enroll(s.gateway, inv["code"], inv["certificate_sha256"])
    assert enroll_raw(s, inv["code"], b"x" * 32)["error"]["reason"] == "invite_closed"
    gw = purser_person.Gateway(state)
    assert ok(gw.call("hello")) == {"peer": "helper"}  # the real helper is unaffected


def test_an_invitation_cant_borrow_a_name(desk):
    s = desk
    leaked = ok(s.p["service"].call("handle.derive", s.service, **{"for": "worker"},
                                    ops=["read"], objects=[INVOICE], expires_in=60))["handle"]
    assert reason(invite(s, name="worker")) == "name_taken"
    assert reason(invite(s, name="client")) == "name_taken"
    # A stranger with the leaked handle still can't use it remotely.
    stranger = RemoteClient(s.port, "worker", Ed25519PrivateKey.generate(), tls_ca=s.lab.tls_ca)
    assert reason(stranger.call("obj.read", leaked, object=INVOICE)) == "unknown_session"


def test_an_invitation_is_no_wider_than_the_inviter(desk):
    s = desk
    assert reason(invite(s, objects=[INVOICE, "obj-elsewhere"])) == "not_narrower"
    assert reason(invite(s, ops=["read", "send"])) == "not_narrower"


def test_an_invitation_survives_a_gateway_restart(desk):
    s = desk
    inv = ok(invite(s))
    s.lab.crash_and_restart()
    s.port = s.lab.remote_port
    s.gateway = f"127.0.0.1:{s.port}"
    state = purser_agent.enroll(s.gateway, inv["code"], inv["certificate_sha256"])
    s.lab.crash_and_restart()
    state["gateway"] = f"127.0.0.1:{s.lab.remote_port}"
    gw = purser_person.Gateway(state)
    assert ok(gw.call("obj.read", gw.handle, object=INVOICE))["version"] == 1


def test_withdrawn_and_unknown_codes(desk):
    s = desk
    inv = ok(invite(s))
    assert ok(s.p["service"].call("agent.invite_cancel", s.service,
                                  invite=inv["invite"])) == {"status": "cancelled"}
    assert enroll_raw(s, inv["code"])["error"]["reason"] == "invite_closed"
    assert enroll_raw(s, "not-a-code")["error"]["reason"] == "unknown_invite"
    assert enroll_raw(s, ok(invite(s))["code"], b"short")["error"]["code"] == "malformed"


def test_the_cli(desk, tmp_path):
    s = desk
    inv = ok(invite(s))
    state = tmp_path / "agent.json"
    run = lambda *a: subprocess.run(  # noqa: E731
        [sys.executable, str(DEVICE / "purser_agent.py"), "--state", str(state), *a],
        capture_output=True, text=True, timeout=30)
    r = run("enroll", "--gateway", s.gateway, "--code", inv["code"],
            "--fingerprint", inv["certificate_sha256"])
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["peer"] == "helper"
    assert oct(state.stat().st_mode & 0o777) == "0o600"
    r = run("call", "obj.read", json.dumps({"object": INVOICE}))
    assert json.loads(r.stdout)["result"]["version"] == 1
    r = run("call", "hello", "--handle", "none")
    assert json.loads(r.stdout)["result"] == {"peer": "helper"}
