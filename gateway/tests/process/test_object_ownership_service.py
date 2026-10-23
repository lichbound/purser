"""D31 on a disposable signed-mode service: owners, a share signed on the owner's device,
and its revocation, observed in the service's own SQLite state."""
import base64
import json
import sqlite3

from harness.soft_passkey import SoftPasskey
from test_pairing import purser_person
from test_root_requests_service import configured, ok
from test_pairing import decide_on_device
from test_service import Running


def pair_as(s, peer):
    passkey = SoftPasskey()
    window = s.ok("pair.open", peer=peer)
    device = purser_person.Device()
    device.post("/enrolled", {"credential_id": passkey.credential_id,
                              "public_key": base64.b64encode(passkey.public_key_spki).decode()})
    device.pair(s.gateway, window["code"], (s.state / "tls/cert.pem").read_text(), peer.title(), timeout=1)
    return device, passkey


def act(device, passkey, action, target):
    _, c = device.get("/action", {"action": action, "target": target})
    assertion = SoftPasskey.to_wire(passkey.assert_(base64.urlsafe_b64decode(c["challenge"] + "==")))
    return device.post("/act", {"nonce": c["nonce"], **assertion})[1]


def test_owner_shares_on_their_device_and_revocation_ends_the_sharers_root(tmp_path):
    state = tmp_path / "service"
    configured(state)
    s = Running(state).start()
    try:
        matt, matt_key = pair_as(s, "matt")
        bob, bob_key = pair_as(s, "bob")
        data = base64.b64encode(b"matt's plan").decode()
        refused = s.op("store.create", object="obj-plan", data=data)
        assert not refused["ok"]  # signed mode: a new document needs its owner
        s.ok("store.create", object="obj-plan", data=data, owner="matt")
        assert not s.op("object.assign_owners", owner="bob", objects=["obj-plan"])["ok"]
        listed = s.ok("object.list")["objects"]
        assert listed == [{"object": "obj-plan", "owner": "matt", "shares": []}]
        assert "matt's plan" not in json.dumps(listed)

        # Bob can't sign a root over matt's document until matt shares it.
        scope = {"ops": ["read"], "objects": ["obj-plan"], "budget": 0, "expires_in": 300}
        early = bob.gateway.call("root.request", person="bob", scope=scope, idem="early")
        assert early["error"]["reason"] == "out_of_scope"

        shared = act(matt, matt_key, "share_object",
                     json.dumps({"object": "obj-plan", "person": "bob", "level": "read", "reshare": False}))
        assert shared["ok"], shared
        assert bob.get("/objects", {})[1]["received"][0]["object"] == "obj-plan"
        rid = ok(bob.gateway.call("root.request", person="bob", scope=scope, idem="after"))["request"]
        assert decide_on_device(bob, bob_key, rid)["ok"]
        handle = ok(bob.gateway.call("root.status", request=rid))["handle"]
        assert base64.b64decode(ok(bob.gateway.call("obj.read", handle, object="obj-plan"))["data"]) == b"matt's plan"

        sid = matt.get("/objects", {})[1]["granted"][0]["share"]
        assert act(matt, matt_key, "revoke_share", sid)["ok"]
        denied = bob.gateway.call("obj.read", handle, object="obj-plan")
        assert denied["error"]["reason"] == "out_of_scope"
        with sqlite3.connect(state / "broker.db") as db:  # independent of the gateway's replies
            assert db.execute("SELECT revoked FROM object_shares WHERE share=?", (sid,)).fetchone() == (1,)
            assert db.execute("SELECT share FROM root_object_basis").fetchall() == [(sid,)]
    finally:
        s.stop()
