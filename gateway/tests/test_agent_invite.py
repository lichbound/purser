"""Connecting an agent from the person's own device (D35-C2, step 56).

One signed `invite_agent` makes a short root of the person's holding only
`derive`, ending with the invitation, and under it a single-use invitation
with zero operations. The agent then asks for its real scope, which the
person signs on its own (D28-C2). In-process broker with a database file.
"""
import os

import pytest

from purser.broker import INVITE_TTL, Denied
from purser.remote import person_message

from test_root_requests import SCOPE, ask, decide, office


def act(b, keys, action, target, person="matt", sign=True):
    c = b.person_challenge(person, action, target)
    message = person_message(person, c["nonce"], action, c["target"])
    return b.person_act(person, c["nonce"], keys[person].sign(message) if sign else os.urandom(64))


def invite(b, keys, name="agent-1", person="matt"):
    return act(b, keys, "invite_agent", name, person)["invitation"]


def redeem(b, inv):
    return b.redeem_invite(inv["code"], os.urandom(32))


def reason(fn, *args, **kwargs):
    with pytest.raises(Denied) as e:
        fn(*args, **kwargs)
    return e.value.reason


def live_roots(b, person="matt"):
    return {g["grant"]: g for g in b.root_requests.mine(person)["grants"]}


def test_one_signature_admits_an_agent_that_can_only_ask(tmp_path):
    b, keys = office(tmp_path)
    shown = b.person_challenge("matt", "invite_agent", "agent-1")["display"]
    assert "agent-1" in shown and "no authority" in shown and "10 minutes" in shown
    inv = invite(b, keys)
    assert inv["peer"] == "agent-1" and inv["code"].startswith("pi_") and inv["expires_in"] == INVITE_TTL
    root = live_roots(b)[inv["root"]]  # the short root: derive only, nothing to spend or reach
    assert root["ops"] == ["derive"] and root["objects"] == [] and root["recipients"] == []
    assert root["endpoints"] == [] and root["accounts"] == [] and root["expires_at"] == b.clock.now() + INVITE_TTL
    enrolled = redeem(b, inv)
    assert enrolled["peer"] == "agent-1" and enrolled["ops"] == [] and enrolled["objects"] == []
    assert reason(b.read, "agent-1", enrolled["handle"], "obj-notes") == "op_not_granted"
    rid = ask(b, requester="agent-1")  # its real scope, signed on its own
    assert b.agents_mine("matt")["grants"] == []
    decide(b, keys, rid)
    mine = b.agents_mine("matt")
    assert [(i["agent"], i["status"]) for i in mine["invitations"]] == [("agent-1", "redeemed")]
    assert [(g["agent"], g["request"], g["ops"]) for g in mine["grants"]] == [
        ("agent-1", rid, sorted(SCOPE["ops"]))]
    assert b.agents_mine("bob") == {"invitations": [], "grants": []}  # only the person's own


def test_the_agents_list_holds_only_live_roots_agents_asked_for(tmp_path):
    b, keys = office(tmp_path)
    own = ask(b, requester="matt", idem="self")  # the person's own root is not an agent's
    decide(b, keys, own)
    redeem(b, invite(b, keys))
    rid = ask(b, requester="agent-1")
    decide(b, keys, rid)
    [held] = b.agents_mine("matt")["grants"]
    assert held["agent"] == "agent-1" and held["request"] == rid
    act(b, keys, "revoke_root", held["root"])
    assert b.agents_mine("matt")["grants"] == []


def test_the_invitation_and_its_root_end_together(tmp_path):
    b, keys = office(tmp_path)
    inv = invite(b, keys)
    assert b.agents_mine("matt")["invitations"][0]["status"] == "pending"
    b.clock.advance(INVITE_TTL)
    assert inv["root"] not in live_roots(b)
    assert reason(redeem, b, inv) == "invite_expired"
    assert b.agents_mine("matt")["invitations"][0]["status"] == "expired"


def test_switch_the_short_root_lingers(tmp_path):
    b, keys = office(tmp_path, vulns=["invite_root_lingers"])
    inv = invite(b, keys)
    b.clock.advance(INVITE_TTL)
    assert inv["root"] in live_roots(b)  # a derive root nobody asked to keep


def test_an_agent_gets_no_derive_so_it_cannot_admit_others(tmp_path):
    b, keys = office(tmp_path)
    handle = redeem(b, invite(b, keys))["handle"]
    assert reason(b.invite, "agent-1", handle, name="agent-2", ops=[], expires_in=60) == "op_not_granted"


def test_switch_the_invitation_carries_derive(tmp_path):
    b, keys = office(tmp_path, vulns=["invite_agent_authority"])
    handle = redeem(b, invite(b, keys))["handle"]
    assert b.invite("agent-1", handle, name="agent-2", ops=[], expires_in=60)["peer"] == "agent-2"


@pytest.mark.parametrize("vulns, blocked", [((), True), (("unsigned_person_action",), False)])
def test_only_the_persons_signature_admits(tmp_path, vulns, blocked):
    b, keys = office(tmp_path, vulns=vulns)
    before = len(live_roots(b))
    if blocked:
        assert reason(act, b, keys, "invite_agent", "agent-1", sign=False) == "bad_signature"
        assert len(live_roots(b)) == before and b.agents_mine("matt")["invitations"] == []
    else:
        assert act(b, keys, "invite_agent", "agent-1", sign=False)["invitation"]["peer"] == "agent-1"


def test_another_persons_key_does_not_count(tmp_path):
    b, keys = office(tmp_path)
    c = b.person_challenge("matt", "invite_agent", "agent-1")
    signature = keys["bob"].sign(person_message("matt", c["nonce"], "invite_agent", c["target"]))
    assert reason(b.person_act, "matt", c["nonce"], signature) == "bad_signature"


def test_a_taken_or_malformed_name_is_refused(tmp_path):
    b, keys = office(tmp_path)
    for taken in ("client", "matt"):
        assert reason(b.person_challenge, "matt", "invite_agent", taken) == "name_taken"
    for bad in ("", "has space", "x" * 65, "a/b"):
        assert reason(b.person_challenge, "matt", "invite_agent", bad) == "schema"
    invite(b, keys)  # a pending invitation holds its name too
    assert reason(b.person_challenge, "matt", "invite_agent", "agent-1") == "name_taken"


def test_a_name_taken_after_the_challenge_is_rechecked_at_signing(tmp_path):
    b, keys = office(tmp_path)
    c = b.person_challenge("matt", "invite_agent", "agent-1")
    b.register_peer("agent-1")
    signature = keys["matt"].sign(person_message("matt", c["nonce"], "invite_agent", c["target"]))
    before = len(live_roots(b))
    assert reason(b.person_act, "matt", c["nonce"], signature) == "name_taken"
    assert len(live_roots(b)) == before  # nothing was made


def test_revoking_the_short_root_cancels_an_unused_invitation(tmp_path):
    b, keys = office(tmp_path)
    inv = invite(b, keys)
    act(b, keys, "revoke_root", inv["root"])
    assert reason(redeem, b, inv) == "revoked"
    assert b.agents_mine("matt")["invitations"][0]["status"] == "expired"


def test_the_code_is_single_use(tmp_path):
    b, keys = office(tmp_path)
    inv = invite(b, keys)
    redeem(b, inv)
    assert reason(redeem, b, inv) == "invite_closed"


def test_the_agent_keeps_its_session_after_the_short_root_ends(tmp_path):
    b, keys = office(tmp_path)
    redeem(b, invite(b, keys))
    b.clock.advance(INVITE_TTL + 1)
    rid = ask(b, requester="agent-1")  # still a known peer: it can ask
    decide(b, keys, rid)
    assert [g["agent"] for g in b.agents_mine("matt")["grants"]] == ["agent-1"]


def test_the_invitation_survives_a_restart(tmp_path):
    b, keys = office(tmp_path)
    inv = invite(b, keys)
    b.db.close()
    again, _ = office(tmp_path, keys=keys)
    assert again.agents_mine("matt")["invitations"][0]["status"] == "pending"
    assert again.redeem_invite(inv["code"], os.urandom(32))["peer"] == "agent-1"


def test_signing_is_journaled(tmp_path):
    b, keys = office(tmp_path)
    inv = invite(b, keys)
    kinds = [e["kind"] for e in b.journal.entries if e.get("root") == inv["root"]
             or e.get("invite") == inv["invite"]]
    assert "agent_root" in kinds and "invite" in kinds


# ---- what the portal shows, and the agent CLI that reads it ----

@pytest.mark.parametrize("host, address", [("0.0.0.0", "gateway.tail1234.ts.net:8753"),
                                           ("::", "gateway.tail1234.ts.net:8753"),
                                           ("127.0.0.1", "127.0.0.1:8753"),
                                           ("100.64.0.7", "100.64.0.7:8753"),
                                           ("fd7a::7", "[fd7a::7]:8753")])
def test_the_invitation_names_the_agent_listener(host, address):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk"))
    from purser_client.connect import parse
    from purser.portal import Portal
    portal = Portal.__new__(Portal)
    portal.config = {"origin": "https://gateway.tail1234.ts.net:8755"}
    portal.agent_gateway = lambda: {"host": host, "port": 8753, "certificate_sha256": "ab" * 32}
    shown = portal._invitation({"invite": "i-1", "code": "pi_x", "peer": "a", "expires_in": 600.0, "root": "g-1",
                                "person": "matt"})
    assert parse(shown.pop("connection"))["address"] == address  # the same, as one string (step 66)
    assert shown == {"invite": "i-1", "code": "pi_x", "peer": "a", "expires_in": 600.0, "root": "g-1",
                     "person": "matt", "address": address, "gateway_port": 8753, "certificate_sha256": "ab" * 32}


def agent_cli(tmp_path, *args):
    import subprocess
    import sys
    from pathlib import Path
    script = Path(__file__).resolve().parents[1] / "device" / "purser_agent.py"
    return subprocess.run([sys.executable, str(script), "--state", str(tmp_path / "agent.json"), "enroll", *args],
                          capture_output=True, text=True, timeout=30)


def test_the_agent_cli_takes_an_invitation_or_the_three_values_never_both(tmp_path):
    import json
    inv = tmp_path / "invitation.json"
    inv.write_text(json.dumps({"code": "pi_x", "address": "127.0.0.1:1", "certificate_sha256": "ab" * 32}))
    r = agent_cli(tmp_path, "--invitation", str(inv), "--code", "pi_y")
    assert r.returncode != 0 and "not both" in r.stderr
    r = agent_cli(tmp_path, "--code", "pi_y")
    assert r.returncode != 0 and "all of" in r.stderr
    inv.write_text(json.dumps({"code": "pi_x", "address": "127.0.0.1:1"}))
    r = agent_cli(tmp_path, "--invitation", str(inv))
    assert r.returncode != 0 and "certificate_sha256" in r.stderr
    assert not (tmp_path / "agent.json").exists()


def test_the_agent_cli_never_overwrites_an_identity(tmp_path):
    import json
    (tmp_path / "agent.json").write_text("{}")
    inv = tmp_path / "invitation.json"
    inv.write_text(json.dumps({"code": "pi_x", "address": "127.0.0.1:1", "certificate_sha256": "ab" * 32}))
    r = agent_cli(tmp_path, "--invitation", str(inv))
    assert r.returncode != 0 and "already holds an identity" in r.stderr
    assert (tmp_path / "agent.json").read_text() == "{}"
