"""Connecting an agent from the portal (D35-C2, step 56), through a running service.

A phone signs `invite_agent` in the portal and is shown the invitation once.
`purser_agent.py enroll --invitation` runs as its own process with that JSON,
making the agent's key on its side. The agent, with no operations, asks for its
scope; the request waits in the portal until the phone signs it. Outcomes are
read from the state database, the agent's own process and the portal.
"""

import json
import sqlite3
import subprocess
import sys

import pytest

from harness.portal_lab import b64url, unb64url
from test_first_person import act, first_device
from test_phone_enrollment import Home, journal, phone
from test_service import GATEWAY
from purser_client import Client, Identity  # after test_service, which puts the SDK on the path

DEVICE = GATEWAY / "device"
SCOPE = {"ops": ["send"], "recipients": ["friend@example.test"], "budget": 1, "expires_in": 600}


@pytest.fixture
def home(tmp_path):
    h = Home(tmp_path)
    yield h
    h.stop()


def enroll(tmp_path, invitation, name="agent"):
    path = tmp_path / "invitation.json"
    path.write_text(json.dumps(invitation))
    state = tmp_path / f"{name}.json"
    r = subprocess.run([sys.executable, str(DEVICE / "purser_agent.py"), "--state", str(state),
                        "enroll", "--invitation", str(path)], capture_output=True, text=True, timeout=60)
    return r, state


def decide(tab, passkey, aid):
    begin = tab.post("/api/decide/begin", {"id": aid, "approve": True}).json()
    proof = passkey.assert_(unb64url(begin["challenge"]))
    return tab.post("/api/decide/finish", {"id": aid, "approve": True, "display_sha256": begin["display_sha256"],
                                           **{k: b64url(v) for k, v in proof.items()}})


def grants_db(s):
    with sqlite3.connect(s.state / "broker.db") as db:
        return {gid: (holder, parent, json.loads(ops)) for gid, holder, parent, ops in
                db.execute("SELECT gid, holder, parent, ops FROM grants")}


def test_connect_an_agent_from_the_portal_end_to_end(home, tmp_path):
    s = home.start()
    tab, p, _ = first_device(home, s)
    start = {i["item"]: i for i in tab.get("/api/start").json()["items"]}
    assert start["agent"] == {"item": "agent", "done": False, "available": True}
    begin, finish = act(tab, p, "invite_agent", "laptop-agent")
    assert "code" not in begin and "invitation" not in begin and "laptop-agent" in begin["display"]  # nothing before signing
    assert finish.status == 200, finish.body
    inv = finish.json()["invitation"]
    status = s.ok("status")
    assert inv["certificate_sha256"] == status["certificate_sha256"]
    assert inv["address"] == status["remote"] and inv["gateway_port"] == int(status["remote"].rsplit(":", 1)[1])
    # The short root in the database: the person's, derive only.
    holder, parent, ops = grants_db(s)[inv["root"]]
    assert (holder, parent, ops) == ("matt", None, ["derive"])
    listed = tab.get("/api/agents").json()
    assert [(i["agent"], i["status"]) for i in listed["invitations"]] == [("laptop-agent", "pending")]
    # The agent, in its own process, enrolls with the JSON as shown.
    r, state = enroll(tmp_path, inv)
    assert r.returncode == 0, r.stderr
    enrolled = json.loads(r.stdout)
    assert enrolled["peer"] == "laptop-agent" and enrolled["ops"] == []
    agent_grants = [g for g, (h, par, _) in grants_db(s).items() if h == "laptop-agent"]
    assert [grants_db(s)[g] for g in agent_grants] == [("laptop-agent", inv["root"], [])]
    # It can only ask; the request waits in the portal until the phone signs it.
    identity = Identity.load(state)
    with Client.remote(identity) as client:
        with pytest.raises(Exception, match="op_not_granted"):
            client.call("obj.read", identity.handle, object="obj-notes")
        request = client.call("root.request", person="matt", scope=SCOPE, idem="laptop-1")
    waiting = tab.get("/api/pending").json()["pending"]
    assert [(w["kind"], w["approval"]) for w in waiting] == [("root", request["request"])]
    assert decide(tab, p, request["request"]).status == 200
    mine = tab.get("/api/agents").json()
    assert [(g["agent"], g["ops"]) for g in mine["grants"]] == [("laptop-agent", ["send"])]
    assert mine["invitations"][0]["status"] == "redeemed"
    start = {i["item"]: i for i in tab.get("/api/start").json()["items"]}
    assert start["agent"]["done"] is True
    assert any(e["kind"] == "person_action" and e["action"] == "invite_agent"
               and e["target"] == "laptop-agent" for e in journal(s))


@pytest.mark.parametrize("vulns", [(), ("portal_any_device_signs",)], ids=["real", "portal_any_device_signs"])
def test_another_devices_signature_opens_no_invitation(home, vulns):
    s = home.start(vulns)
    tab, p, _ = first_device(home, s)
    begin = tab.post("/api/action/begin", {"action": "invite_agent", "target": "laptop-agent"}).json()
    proof = phone().assert_(unb64url(begin["challenge"]))  # a key that isn't this device's
    finish = tab.post("/api/action/finish", {"nonce": begin["nonce"], **{k: b64url(v) for k, v in proof.items()}})
    assert finish.status == 400
    assert tab.get("/api/agents").json()["invitations"] == []


def test_the_invitation_is_shown_once_and_the_code_works_once(home, tmp_path):
    s = home.start()
    tab, p, _ = first_device(home, s)
    inv = act(tab, p, "invite_agent", "laptop-agent")[1].json()["invitation"]
    assert inv["code"] not in json.dumps(tab.get("/api/agents").json())
    assert inv["code"] not in (s.state / "broker.db").read_bytes().decode("latin-1")  # kept only as a hash
    assert enroll(tmp_path, inv, "first")[0].returncode == 0
    r, _ = enroll(tmp_path, inv, "second")
    assert r.returncode != 0 and "invite_closed" in r.stderr


def test_revoking_the_short_root_cancels_the_invitation(home, tmp_path):
    s = home.start()
    tab, p, _ = first_device(home, s)
    inv = act(tab, p, "invite_agent", "laptop-agent")[1].json()["invitation"]
    assert act(tab, p, "revoke_root", inv["root"])[1].status == 200
    r, state = enroll(tmp_path, inv)
    assert r.returncode != 0 and "revoked" in r.stderr and not state.exists()
    assert tab.get("/api/agents").json()["invitations"][0]["status"] == "expired"


def test_a_taken_name_is_refused_before_signing(home):
    s = home.start()
    tab, p, _ = first_device(home, s)
    assert act(tab, p, "invite_agent", "laptop-agent")[1].status == 200
    again = tab.post("/api/action/begin", {"action": "invite_agent", "target": "laptop-agent"})
    assert again.status == 400 and again.json() == {"error": "name_taken"}
    assert tab.post("/api/action/begin", {"action": "invite_agent", "target": "no spaces"}).json() == {
        "error": "schema"}


def test_the_helper_can_connect_an_agent_too(home, tmp_path):
    """The same signed action from the PC/Mac helper: the invitation names the gateway it paired with."""
    from test_phone_enrollment import helper_act
    from test_root_requests_service import pair
    s = home.start()
    mac, key = pair(s)
    reply = helper_act(mac, key, "invite_agent", "desk-agent")
    assert reply["ok"], reply
    inv = reply["invitation"]
    assert inv["address"] == s.gateway and inv["certificate_sha256"] == s.ok("status")["certificate_sha256"]
    r, _ = enroll(tmp_path, inv)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["peer"] == "desk-agent" and json.loads(r.stdout)["ops"] == []
