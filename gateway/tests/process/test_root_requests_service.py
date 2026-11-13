"""Signed roots on disposable services, through the real device and SDK.

Provider logs and SQLite are independent of the gateway's claimed outcome.
"""
import base64
import json
import sqlite3

import pytest

from harness.soft_passkey import SoftPasskey
from test_service import Running, Client, Denied, WebService, enroll
from test_pairing import purser_person, decide_on_device

CAPS = {"ops": ["read", "write", "send", "http", "derive"], "max_seconds": 3600,
        "budgets": {"send": 3, "http": 5}}


def configured(path, caps=CAPS, origins=()):
    """Signed mode; matt's envelope (D31(4)) holds the lab mail recipient and these origins."""
    if caps is not None and "envelopes" not in caps:
        caps = {**caps, "envelopes": {"matt": {"recipients": ["friend@example.test"],
                                               "endpoints": [f"POST {o}/" for o in origins]}}}
    path.mkdir(parents=True, exist_ok=True)
    (path / "service.json").write_text(json.dumps({"locker": "file", "root_request_caps": caps,
                                                  "settle_seconds": 0, "health_seconds": 0}))


def pair(s):
    passkey = SoftPasskey()
    window = s.ok("pair.open", peer="matt")
    device = purser_person.Device()
    device.post("/enrolled", {"credential_id": passkey.credential_id,
                              "public_key": base64.b64encode(passkey.public_key_spki).decode()})
    device.pair(s.gateway, window["code"], (s.state / "tls/cert.pem").read_text(), "Matt", timeout=1)
    return device, passkey


def ok(reply):
    assert reply["ok"], reply
    return reply["result"]


def body(s, request):
    with sqlite3.connect(s.state / "broker.db") as db:
        return json.loads(db.execute("SELECT body FROM root_requests WHERE request=?", (request,)).fetchone()[0])


def test_fresh_device_can_approve_without_an_effect_grant_then_sdk_asks(tmp_path):
    state = tmp_path / "service"
    api = WebService()
    configured(state, origins=[api.origin])
    s = Running(state).start()
    try:
        assert s.ok("status")["root_authority"]["mode"] == "signed"
        assert s.op("root.issue", holder="matt", ops=["http"], expires_in=300)["error"]["reason"] == "person_signature_required"
        device, passkey = pair(s)
        assert device.state["handles"] == []
        assert device.get("/pending", {})[1]["pending"] == []
        account = s.ok("account.add", name="matt/api", kind="http", config={"origin": api.origin},
                       credential="Bearer synthetic-root36", header="Authorization")
        assert decide_on_device(device, passkey, account["request"])["ok"]
        scope = {"ops": ["http", "derive"], "endpoints": [f"POST {api.origin}/"],
                 "accounts": ["matt/api"], "budget": 2, "expires_in": 300}
        own = ok(device.gateway.call("root.request", person="matt", scope=scope, idem="first"))["request"]
        assert s.ok("root.list")["roots"] == [] and api.log == []
        assert decide_on_device(device, passkey, own)["ok"]
        assert device.get("/grants", {})[1]["grants"][0]["bounds"]["accounts"] == ["matt/api"]
        parent = device.gateway.handle
        inv = ok(device.gateway.call("agent.invite", parent, name="client36", ops=["http"],
                                     endpoints=scope["endpoints"], accounts=["matt/api"], expires_in=200))
        identity = enroll(s.gateway, code=inv["code"], fingerprint=s.ok("status")["certificate_sha256"])
        with Client.remote(identity) as client:
            requested = client.request_root("matt", {**scope, "ops": ["http"]}, idem="report-36")
            rid = requested["request"]
            assert requested["status"] == "pending" and "handle" not in requested
            assert len(s.ok("root.list")["roots"]) == 1 and api.log == []
            assert decide_on_device(device, passkey, rid)["ok"]
            result = client.root_status(rid)
            client.handle = result["handle"]
            assert client.http("POST", api.origin + "/v1/things", idem="once", body=b"{}").succeeded
            assert len(api.log) == 1
            assert api.log[0]["headers"]["authorization"] == "Bearer synthetic-root36"
            recorded = body(s, rid)
            assert recorded["device"] == device.state["device"] and recorded["proof"]["passkey"]
            with sqlite3.connect(state / "broker.db") as db:
                pid = json.loads(db.execute("SELECT pools FROM grants WHERE gid=?", (result["root"],)).fetchone()[0])[0]
                assert db.execute("SELECT lim,spent,reserved FROM pools WHERE pid=?", (pid,)).fetchone() == (2, 1, 0)
        # Removing settings cannot reopen unsigned roots. Existing authority survives.
        s.stop()
        configured(state, None)
        s = Running(state).start()
        assert s.ok("status")["root_authority"] == {"mode": "signed", "requests_enabled": False, "caps": None}
        for op in ("root.issue", "root.invite"):
            assert s.op(op)["error"]["reason"] == "person_signature_required"
        identity.address = s.gateway
        with Client.remote(identity) as client:
            assert client.root_status(rid)["handle"] == result["handle"]
            client.handle = result["handle"]
            assert client.describe()["sends_left"] == 1
        # Person signing revocation ends the whole tree without undoing its effect.
        device.state["gateway"] = s.gateway
        device.gateway = purser_person.Gateway(device.state)
        _, challenge = device.get("/action", {"action": "revoke_root", "target": result["root"]})
        assertion = SoftPasskey.to_wire(passkey.assert_(base64.urlsafe_b64decode(challenge["challenge"] + "==")))
        assert device.post("/act", {"nonce": challenge["nonce"], **assertion})[1]["ok"]
        with Client.remote(identity) as client:
            client.handle = result["handle"]
            with pytest.raises(Denied, match="revoked"):
                client.http("POST", api.origin + "/v1/things", idem="after-stop", body=b"{}")
        assert len(api.log) == 1
        with sqlite3.connect(state / "broker.db") as db:
            assert db.execute("SELECT spent,reserved FROM pools WHERE pid=?", (pid,)).fetchone() == (1, 0)
    finally:
        s.stop()
        api.close()


@pytest.mark.parametrize("vulnerable", [False, True])
def test_operator_cannot_create_or_delegate_after_cutover(tmp_path, vulnerable):
    state = tmp_path / "service"
    s = Running(state).start()
    root = s.ok("root.issue", holder="matt", ops=["read", "derive"], expires_in=300)["grant"]
    s.stop()
    configured(state)
    s = Running(state, ["operator_unsigned_roots"] if vulnerable else []).start()
    try:
        reply = s.op("root.issue", holder="other", ops=["read"], expires_in=300)
        delegated = s.op("root.invite", grant=root, name="unsigned36", ops=["read"], expires_in=100)
        assert reply["ok"] is vulnerable and delegated["ok"] is vulnerable
        with sqlite3.connect(state / "broker.db") as db:
            assert db.execute("SELECT COUNT(*) FROM grants WHERE parent IS NULL").fetchone()[0] == (2 if vulnerable else 1)
            assert bool(db.execute("SELECT 1 FROM invites").fetchone()) is vulnerable
    finally:
        s.stop()


@pytest.mark.parametrize("vulnerable", [False, True])
def test_removing_caps_cannot_reopen_unsigned_roots(tmp_path, vulnerable):
    state = tmp_path / "service"
    configured(state)
    s = Running(state).start()
    s.stop()
    configured(state, None)
    s = Running(state, ["operator_forget_signed_cutover"] if vulnerable else []).start()
    try:
        reply = s.op("root.issue", holder="matt", ops=["read"], expires_in=300)
        assert reply["ok"] is vulnerable
        with sqlite3.connect(state / "broker.db") as db:
            assert bool(db.execute("SELECT 1 FROM grants").fetchone()) is vulnerable
    finally:
        s.stop()
