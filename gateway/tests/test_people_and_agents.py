"""D36 slice 2 (step 66) in one process: a picked first access, enrollment that survives a lost reply,
and a person removing their own agent. Synthetic keys and documents; a database file."""
import base64
import fcntl
import json
import os
import sys
from pathlib import Path

import pytest

from purser import display
from purser.broker import INVITE_TTL
from purser.portal import connection_string
from purser.remote import person_message, root_message

from test_agent_invite import act, live_roots, reason
from test_root_requests import ask, decide, office

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk"))
from purser_client import AccessSession, ReplyLost, Unavailable, default_access_path  # noqa: E402
from purser_client import connect as connect_with  # noqa: E402
from purser_client.connect import parse  # noqa: E402

connecting = sys.modules["purser_client.connect"]
PICK = {"ops": ["read", "send"], "objects": ["obj-notes"], "recipients": ["recipient@example.test"],
        "budget": 2, "expires_in": 600}


def target(name="agent-1", access=PICK):
    return json.dumps({"agent": name, "access": access})


def invite(b, keys, name="agent-1", access=PICK):
    return act(b, keys, "invite_agent", target(name, access))["invitation"]


def join(b, keys, name="agent-1", access=PICK):
    """An agent connected by matt: its session key, handle and invitation."""
    inv, key = invite(b, keys, name, access), os.urandom(32)
    return key, b.redeem_invite(inv["code"], key)["handle"], inv


# ---- the first access a person picks (D36(5)) ----------------------------------------------

def test_a_picked_access_is_shown_signed_and_handed_on_but_grants_nothing(tmp_path):
    b, keys = office(tmp_path)
    c = b.person_challenge("matt", "invite_agent", target())
    for words in ("agent-1", "no authority", "It will first ask you for:", "Read: obj-notes",
                  "at most 2 emails, only to: recipient@example.test", "For: 10 minutes"):
        assert words in c["display"]
    before = set(live_roots(b))
    inv = b.person_act("matt", c["nonce"], keys["matt"].sign(
        person_message("matt", c["nonce"], "invite_agent", c["target"])))["invitation"]
    assert inv["peer"] == "agent-1" and inv["person"] == "matt"
    assert inv["access"]["ops"] == ["read", "send"] and inv["access"]["budget"] == 2
    [root] = set(live_roots(b)) - before
    assert live_roots(b)[root]["ops"] == ["derive"] and live_roots(b)[root]["objects"] == []
    enrolled = b.redeem_invite(inv["code"], os.urandom(32))
    assert enrolled["ops"] == [] and enrolled["objects"] == [] and enrolled["recipients"] == []
    assert reason(b.read, "agent-1", enrolled["handle"], "obj-notes") == "op_not_granted"
    assert b.root_requests.pending("matt")["pending"] == []  # nothing is asked for it either


@pytest.mark.parametrize("change, why", [
    ({"objects": ["obj-missing"]}, "out_of_scope"),
    ({"recipients": ["stranger@example.test"]}, "out_of_scope"),
    ({"budget": 4}, "root_cap_exceeded"),
    ({"expires_in": 3601}, "root_cap_exceeded"),
    ({"accounts": ["bob/mail"]}, "out_of_scope"),
    ({"ops": []}, "schema"),
    ({"surprise": 1}, "schema")])
def test_a_pick_the_gateway_would_refuse_is_refused_before_signing(tmp_path, change, why):
    b, _ = office(tmp_path)
    assert reason(b.person_challenge, "matt", "invite_agent", target(access={**PICK, **change})) == why


@pytest.mark.parametrize("bad", ["{", "{}", '{"agent":"a"}', '{"agent":"a b","access":{}}', '{"agent":"a","access":[]}',
                                 '{"agent":["a"],"access":{}}', '{"agent":"a","access":{},"more":1}'])
def test_a_malformed_pick_is_refused(tmp_path, bad):
    b, _ = office(tmp_path)
    assert reason(b.person_challenge, "matt", "invite_agent", bad) == "schema"


def test_what_was_picked_is_checked_again_at_signing(tmp_path):
    b, keys = office(tmp_path)
    c = b.person_challenge("matt", "invite_agent", target())
    b.root_requests.caps["envelopes"]["matt"]["recipients"] = []
    signature = keys["matt"].sign(person_message("matt", c["nonce"], "invite_agent", c["target"]))
    assert reason(b.person_act, "matt", c["nonce"], signature) == "out_of_scope"
    assert b.agents_mine("matt")["invitations"] == []


def test_the_summary_leaves_nothing_out():
    scope = {"ops": ["derive", "http", "read"], "objects": ["a", "b"], "writes": None, "pins": {"a": 2},
             "recipients": [], "endpoints": ["GET https://x.example/"], "accounts": ["matt/x"], "budget": 3,
             "expires_in": 5400, "max_recipients": 1}
    text = display.first_access(scope)
    for words in ("Read: a, b", "Also: derive, http", "Using: matt/x", "GET https://x.example/", '"a": 2',
                  "max_recipients: 1", "For: 90 minutes"):
        assert words in text
    assert "Change: b" in display.first_access({**scope, "ops": ["read", "write"]})


def marks(b, rid, person="matt"):
    return b.root_requests.first_access(person, rid)


@pytest.mark.parametrize("vulns", [(), ("first_access_unmarked",)], ids=["real", "first_access_unmarked"])
def test_a_first_request_that_isnt_what_was_picked_is_pointed_out(tmp_path, vulns):
    b, keys = office(tmp_path, vulns=vulns)
    join(b, keys)
    more = ask(b, {**PICK, "budget": 3}, requester="agent-1", idem="more")
    assert marks(b, more) == ("picked" if vulns else "different")
    same = ask(b, PICK, requester="agent-1", idem="same")
    assert marks(b, same) == "picked"
    decide(b, keys, same)
    if not vulns:
        assert marks(b, more) is None  # later requests are ordinary ones


def test_only_an_agent_with_a_pick_is_marked_and_only_for_its_person(tmp_path):
    b, keys = office(tmp_path)
    assert marks(b, ask(b)) is None  # a client no invitation of matt's admitted
    act(b, keys, "invite_agent", "agent-2")
    join(b, keys)
    rid = ask(b, {"ops": ["send"], "recipients": ["recipient@example.test"], "budget": 1, "expires_in": 60},
              requester="agent-1", person="bob", idem="for-bob")
    assert marks(b, rid, "bob") is None  # bob picked nothing for matt's agent


def test_the_choices_are_the_persons_own(tmp_path):
    b, _ = office(tmp_path)
    mine, bobs = (b.root_requests.first_access_choices(p) for p in ("matt", "bob"))
    assert mine == {"available": True, "ops": ["read", "send", "write"], "max_seconds": 3600, "max_emails": 3,
                    "recipients": ["recipient@example.test"], "mail_accounts": [],
                    "documents": [{"object": "obj-notes", "level": "write"}]}
    assert bobs["documents"] == []
    assert reason(b.root_requests.first_access_choices, "client") == "not_a_person"
    b.root_requests.caps = None
    assert b.root_requests.first_access_choices("matt") == {"available": False}


# ---- a lost enrollment reply (X02) ----------------------------------------------------------

@pytest.mark.parametrize("vulns", [(), ("enroll_retry_any_key",)], ids=["real", "enroll_retry_any_key"])
def test_the_same_key_gets_the_same_answer_and_another_gets_none(tmp_path, vulns):
    b, keys = office(tmp_path, vulns=vulns)
    inv, key = invite(b, keys), os.urandom(32)
    first = b.redeem_invite(inv["code"], key)
    count = b.db.execute("SELECT COUNT(*) FROM grants").fetchone()
    assert b.redeem_invite(inv["code"], key) == first
    assert b.db.execute("SELECT COUNT(*) FROM grants").fetchone() == count  # nothing new was made
    if vulns:
        assert b.redeem_invite(inv["code"], os.urandom(32))["handle"] == first["handle"]
    else:
        assert reason(b.redeem_invite, inv["code"], os.urandom(32)) == "invite_closed"


def test_a_repeat_ends_with_the_invitation_the_root_and_the_session(tmp_path):
    b, keys = office(tmp_path)
    key, _, inv = join(b, keys)
    b.clock.advance(INVITE_TTL)
    assert reason(b.redeem_invite, inv["code"], key) == "invite_expired"
    key, _, inv = join(b, keys, "agent-2")
    act(b, keys, "revoke_root", inv["root"])
    assert reason(b.redeem_invite, inv["code"], key) == "revoked"
    key, _, inv = join(b, keys, "agent-3")
    act(b, keys, "remove_agent", "agent-3")
    assert reason(b.redeem_invite, inv["code"], key) == "invite_closed"  # a removed agent can't come back in


# ---- removing one's own agent (D36(7)) ------------------------------------------------------

def sessions(b):
    return {p for (p,) in b.db.execute("SELECT peer FROM sessions")}


@pytest.mark.parametrize("vulns", [(), ("remove_keeps_session",), ("remove_keeps_grants",)],
                         ids=["real", "remove_keeps_session", "remove_keeps_grants"])
def test_removing_an_agent_ends_its_session_and_everything_signed_for_it(tmp_path, vulns):
    b, keys = office(tmp_path, vulns=vulns)
    join(b, keys)
    rid = ask(b, PICK, requester="agent-1")
    decide(b, keys, rid)
    waiting = ask(b, PICK, requester="agent-1", idem="waiting")
    handle = b.root_requests.status("agent-1", rid)["handle"]
    assert b.read("agent-1", handle, "obj-notes")
    shown = b.person_challenge("matt", "remove_agent", "agent-1")["display"]
    assert "agent-1" in shown and "Everything you signed for it ends" in shown
    act(b, keys, "remove_agent", "agent-1")
    assert ("agent-1" in sessions(b)) == ("remove_keeps_session" in vulns)
    if "remove_keeps_grants" in vulns:
        assert b.read("agent-1", handle, "obj-notes")
    else:
        assert reason(b.read, "agent-1", handle, "obj-notes") in ("revoked", "ancestor_revoked")
        assert b.agents_mine("matt")["grants"] == []
        assert b.root_requests.row("matt", rid, person=True)["root"] not in live_roots(b)  # its whole root
    assert b.root_requests.pending("matt")["pending"] == []  # its waiting request went with it
    assert reason(b.root_requests.show, "bob", waiting) == "unknown_request"
    if not vulns:
        assert [i["status"] for i in b.agents_mine("matt")["invitations"]] == ["removed"]


def test_removing_leaves_the_persons_other_agents_alone(tmp_path):
    b, keys = office(tmp_path)
    join(b, keys)
    _, _, inv = join(b, keys, "agent-2")
    own = ask(b, requester="matt", idem="own")
    decide(b, keys, own)
    for name in ("agent-1", "agent-2"):
        decide(b, keys, ask(b, PICK, requester=name))
    act(b, keys, "remove_agent", "agent-1")
    assert "agent-2" in sessions(b)
    assert [g["agent"] for g in b.agents_mine("matt")["grants"]] == ["agent-2"]
    assert inv["root"] in live_roots(b) and b.root_requests.status("matt", own)["grant_status"] == "active"


def test_what_another_person_signed_for_the_agent_stays_theirs(tmp_path):
    b, keys = office(tmp_path)
    join(b, keys)
    scope = {"ops": ["send"], "recipients": ["recipient@example.test"], "budget": 1, "expires_in": 60}
    rid = ask(b, scope, requester="agent-1", person="bob")
    value = b.root_requests.row("bob", rid, person=True)
    digest = display.digest(value["display"])
    b.root_requests.decide("bob", rid, True, digest, keys["bob"].sign(root_message(rid, value["fingerprint"], digest, True)))
    act(b, keys, "remove_agent", "agent-1")
    assert len(live_roots(b, "bob")) == 1  # bob's to revoke, and no one can use it without a session


def test_a_grant_passed_to_the_agent_ends_but_not_the_one_it_came_from(tmp_path):
    b, keys = office(tmp_path)
    own = ask(b, requester="matt", idem="own")
    decide(b, keys, own)
    root = b.root_requests.status("matt", own)
    join(b, keys)
    passed = b.derive("matt", root["handle"], for_peer="agent-1", ops=["read"], objects=["obj-notes"], expires_in=60)
    assert b.read("agent-1", passed, "obj-notes")
    act(b, keys, "remove_agent", "agent-1")
    assert reason(b.read, "agent-1", passed, "obj-notes") == "revoked"
    assert b.root_requests.status("matt", own)["grant_status"] == "active"


@pytest.mark.parametrize("vulns", [(), ("remove_any_agent",)], ids=["real", "remove_any_agent"])
def test_only_the_person_who_admitted_an_agent_removes_it(tmp_path, vulns):
    b, keys = office(tmp_path, vulns=vulns)
    join(b, keys)
    if vulns:
        act(b, keys, "remove_agent", "agent-1", person="bob")
        assert "agent-1" not in sessions(b)
    else:
        assert reason(b.person_challenge, "bob", "remove_agent", "agent-1") == "unknown_agent"
        assert "agent-1" in sessions(b)


def test_what_isnt_a_connected_agent_cant_be_removed(tmp_path):
    b, keys = office(tmp_path)
    b.register_session("operators-agent", os.urandom(32))
    invite(b, keys, "not-yet")
    for name in ("matt", "bob", "client", "operators-agent", "not-yet", "nobody", ""):
        assert reason(b.person_challenge, "matt", "remove_agent", name) == "unknown_agent"
    c = b.person_challenge  # and what's removed once is gone at the second signature
    join(b, keys)
    second = c("matt", "remove_agent", "agent-1")
    act(b, keys, "remove_agent", "agent-1")
    signature = keys["matt"].sign(person_message("matt", second["nonce"], "remove_agent", second["target"]))
    assert reason(b.person_act, "matt", second["nonce"], signature) == "unknown_agent"


def test_only_a_signature_removes(tmp_path):
    b, keys = office(tmp_path)
    join(b, keys)
    assert reason(act, b, keys, "remove_agent", "agent-1", sign=False) == "bad_signature"
    assert "agent-1" in sessions(b)


def test_the_name_can_be_used_again_with_nothing_of_the_old_agents(tmp_path):
    b, keys = office(tmp_path)
    join(b, keys)
    old = ask(b, PICK, requester="agent-1")
    decide(b, keys, old)
    old_handle = b.root_requests.status("agent-1", old)["handle"]
    act(b, keys, "remove_agent", "agent-1")
    _, handle, _ = join(b, keys)
    assert reason(b.read, "agent-1", old_handle, "obj-notes") in ("revoked", "ancestor_revoked")
    assert reason(b.root_requests.status, "agent-1", old) == "requester_changed"
    assert [i["status"] for i in b.agents_mine("matt")["invitations"]] == ["removed", "redeemed"]


def bob_signs(b, keys, idem="for-bob"):
    """The handle of a grant bob signs for agent-1."""
    scope = {"ops": ["send"], "recipients": ["recipient@example.test"], "budget": 1, "expires_in": 600}
    rid = ask(b, scope, requester="agent-1", person="bob", idem=idem)
    value = b.root_requests.row("bob", rid, person=True)
    digest = display.digest(value["display"])
    b.root_requests.decide("bob", rid, True, digest, keys["bob"].sign(root_message(rid, value["fingerprint"], digest, True)))
    return b.root_requests.status("agent-1", rid)["handle"]


@pytest.mark.parametrize("ended_by", ["remove_agent", "operator"])
@pytest.mark.parametrize("same_key", [False, True], ids=["new-key", "same-key"])
@pytest.mark.parametrize("vulns", [(), ("reused_name_keeps_grants",)], ids=["real", "reused_name_keeps_grants"])
def test_a_new_agent_of_that_name_cant_use_what_another_person_signed_for_the_old_one(tmp_path, vulns, same_key, ended_by):
    b, keys = office(tmp_path, vulns=vulns)
    key, _, _ = join(b, keys)
    old = bob_signs(b, keys)
    roots = set(live_roots(b, "bob"))
    if ended_by == "operator":
        b.revoke_session("agent-1")
        b._peers.discard("agent-1")  # as a restart would
    else:
        act(b, keys, "remove_agent", "agent-1")
    assert b.describe("agent-1", old)["status"] == "active"  # bob's, until the name is used again
    b.redeem_invite(invite(b, keys)["code"], key if same_key else os.urandom(32))
    if vulns:
        assert b.describe("agent-1", old)["status"] == "active"
        return
    assert reason(b._grant_for, "agent-1", old, "send") == "revoked"
    assert set(live_roots(b, "bob")) == roots  # bob's own root is still bob's
    assert b.agents_mine("bob")["grants"] == []
    assert any(e["kind"] == "revoke" and e.get("why") == "name_reused" for e in b.journal.entries)
    assert b._grant_for("agent-1", bob_signs(b, keys, "again"), "send")  # and bob can sign for the new one


@pytest.mark.parametrize("ended_by", ["remove_agent", "operator"])
@pytest.mark.parametrize("vulns", [(), ("old_invite_owns_agent",)], ids=["real", "old_invite_owns_agent"])
def test_an_old_invitation_gives_no_say_over_a_later_agent_with_the_same_key(tmp_path, vulns, ended_by):
    b, keys = office(tmp_path, vulns=vulns)
    key, _, old = join(b, keys)
    if ended_by == "operator":
        b.revoke_session("agent-1")
        b._peers.discard("agent-1")
    else:
        act(b, keys, "remove_agent", "agent-1")
    inv = act(b, keys, "invite_agent", "agent-1", person="bob")["invitation"]
    handle = b.redeem_invite(inv["code"], key)["handle"]
    status = {p: [i["status"] for i in b.agents_mine(p)["invitations"]] for p in ("matt", "bob")}
    if vulns:
        assert status["matt"] == ["redeemed"] and b._agent_of("matt", "agent-1")
        return
    assert status == {"matt": ["removed"], "bob": ["redeemed"]}
    assert reason(b.redeem_invite, old["code"], key) == "invite_closed"  # nor does its code answer again
    assert b.redeem_invite(inv["code"], key)["handle"] == handle
    assert marks(b, ask(b, PICK, requester="agent-1")) is None  # nor matt's pick count for bob's agent
    assert reason(b.person_challenge, "matt", "remove_agent", "agent-1") == "unknown_agent"
    act(b, keys, "remove_agent", "agent-1", person="bob")
    assert "agent-1" not in sessions(b)


def test_an_operators_agent_with_an_invited_agents_old_key_is_the_operators(tmp_path):
    b, keys = office(tmp_path)
    key, _, _ = join(b, keys)
    b.revoke_session("agent-1")
    b.register_session("agent-1", key)
    assert reason(b.person_challenge, "matt", "remove_agent", "agent-1") == "unknown_agent"


def test_removal_is_journaled_and_survives_a_restart(tmp_path):
    b, keys = office(tmp_path)
    join(b, keys)
    act(b, keys, "remove_agent", "agent-1")
    assert any(e["kind"] == "person_action" and e["action"] == "remove_agent" and e["target"] == "agent-1"
               for e in b.journal.entries)
    b.db.close()
    again, _ = office(tmp_path, keys=keys)
    assert "agent-1" not in sessions(again)


# ---- the connection string, and the agent's side of it -------------------------------------

INVITATION = {"invite": "i-7", "peer": "agent-1", "person": "matt", "code": "pi_secret", "expires_in": 600.0,
              "root": "g-1", "address": "gateway.example:8753", "gateway_port": 8753,
              "certificate_sha256": "ab" * 32, "access": PICK}


def test_the_string_holds_what_connecting_needs_and_no_more():
    value = parse(connection_string(INVITATION))
    assert value == {k: INVITATION[k] for k in
                     ("invite", "peer", "person", "code", "address", "certificate_sha256", "access")}
    text = connection_string(INVITATION)
    assert parse(f"  {text[:50]}\n{text[50:]}\n") == value  # wrapped by a terminal or a mail program
    assert "access" not in parse(connection_string({k: v for k, v in INVITATION.items() if k != "access"}))


def string(**changes):
    value = {k: v for k, v in {**INVITATION, **changes}.items() if v is not None}
    return "purser1." + base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()


@pytest.mark.parametrize("text", ["", "purser1.", "purser2.abcd", string()[:-20], string(code=None), string(peer="../x"),
                                  string(peer="x/y"), string(access=[]), string(certificate_sha256="zz"),
                                  "purser1." + "A" * 20_000, "purser1.W10"])
def test_a_damaged_string_is_refused_before_anything_is_sent(text, tmp_path, monkeypatch):
    monkeypatch.setattr(connecting, "enroll", lambda *a, **k: pytest.fail("sent"))
    with pytest.raises(ValueError):
        connect_with(text, tmp_path / "a.json")
    assert list(tmp_path.iterdir()) == []


class Gateway:
    """The enrollment and request a gateway answers, losing replies when told to."""

    def __init__(self, monkeypatch, lose=0, lose_request=0):
        self.lose, self.lose_request, self.key, self.asked = lose, lose_request, None, []
        self.removed = False
        monkeypatch.setattr(connecting, "enroll", self.enroll)
        monkeypatch.setattr(connecting.Client, "remote", classmethod(lambda cls, identity, **kw: self.client()))

    def enroll(self, address, *, code, fingerprint, key, **kw):
        from purser_client import Denied, Identity
        if self.key not in (None, key):
            raise Denied("denied", "invite_closed")
        self.key = key
        if self.lose:
            self.lose -= 1
            raise ConnectionResetError("the reply was lost")
        return Identity(address, fingerprint, "agent-1", key, {"handle": "h_1"})

    def client(self):
        gateway = self

        class C:
            __enter__ = lambda c: c
            __exit__ = lambda c, *exc: None

            def call(c, op):
                from purser_client import Denied
                if gateway.removed:
                    raise Denied("denied", "unknown_session")

            def request_root(c, person, scope, *, idem):
                gateway.asked.append((person, scope, idem))
                if gateway.lose_request:
                    gateway.lose_request -= 1
                    raise ReplyLost("root.request", idem, "lost")
                return {"request": "root-1", "status": "pending"}
        return C()


@pytest.mark.parametrize("vulns", [(), ("connect_key_unsaved",)], ids=["real", "connect_key_unsaved"])
def test_a_lost_enrollment_reply_is_finished_by_running_it_again(tmp_path, monkeypatch, vulns):
    gateway, state = Gateway(monkeypatch, lose=1), tmp_path / "a.json"
    with pytest.raises(ConnectionResetError):
        connect_with(string(), state, vulnerabilities=vulns)
    assert not state.exists()
    if vulns:
        with pytest.raises(Exception, match="invite_closed"):
            connect_with(string(), state, vulnerabilities=vulns)
        return
    assert (tmp_path / "a.json.enrolling").stat().st_mode & 0o777 == 0o600
    identity, request = connect_with(string(), state)
    assert identity.key == gateway.key and request["request"] == "root-1"
    assert [p.name for p in tmp_path.iterdir()] == ["a.json"] and state.stat().st_mode & 0o777 == 0o600


def test_a_lost_request_reply_is_asked_again_with_the_same_id(tmp_path, monkeypatch):
    gateway, state = Gateway(monkeypatch, lose_request=1), tmp_path / "a.json"
    with pytest.raises(ReplyLost):
        connect_with(string(), state)
    connect_with(string(), state)
    assert gateway.asked == [("matt", PICK, "first-access-i-7")] * 2


def test_a_new_string_gets_a_new_key_and_an_identity_is_never_replaced(tmp_path, monkeypatch):
    gateway, state = Gateway(monkeypatch, lose=1), tmp_path / "a.json"
    with pytest.raises(ConnectionResetError):
        connect_with(string(), state)
    old, gateway.key = gateway.key, None
    connect_with(string(code="pi_another", invite="i-8"), state)
    assert gateway.key != old
    kept = state.read_bytes()
    with pytest.raises(ValueError, match="another identity"):
        connect_with(string(invite="i-9"), state)
    assert state.read_bytes() == kept


def test_a_removed_agents_name_connects_again_on_the_same_computer(tmp_path, monkeypatch):
    gateway, state = Gateway(monkeypatch), tmp_path / "a.json"
    connect_with(string(), state)
    old = state.read_bytes()
    task = default_access_path(state, "t")
    task.write_text("the old task's")
    lock = task.with_name(task.name + ".lock")
    lock.touch(mode=0o600)
    gateway.removed = True
    with pytest.raises(ValueError, match="was removed from Purser"):  # its own string can't bring it back
        connect_with(string(), state)
    assert state.read_bytes() == old
    gateway.key = None
    fresh = string(code="pi_another", invite="i-8")
    with open(lock) as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        with pytest.raises(ValueError, match="still running as the removed agent"):
            connect_with(fresh, state)
        assert state.read_bytes() == old and task.exists()
    connect_with(fresh, state)
    assert state.read_bytes() != old and not task.exists()
    [aside] = [p for p in tmp_path.iterdir() if p.read_bytes() == old]  # kept, with its tasks' states beside it
    assert default_access_path(aside, "t").read_text() == "the old task's"


def test_a_removed_agent_without_a_pick_can_be_replaced_too(tmp_path, monkeypatch):
    gateway, state = Gateway(monkeypatch), tmp_path / "a.json"
    connect_with(string(access=None), state)
    connect_with(string(access=None), state)  # a repeat
    first, gateway.key, gateway.removed = gateway.key, None, True
    connect_with(string(code="pi_another", invite="i-8", access=None), state)
    assert gateway.key != first


def test_a_refused_code_leaves_no_key_behind(tmp_path, monkeypatch):
    gateway, state = Gateway(monkeypatch), tmp_path / "a.json"
    gateway.key = b"someone else's"
    with pytest.raises(Exception, match="invite_closed"):
        connect_with(string(), state)
    assert list(tmp_path.iterdir()) == []


# ---- the agent takes up its first access once it's signed ----------------------------------

def access_session(tmp_path, first=True):
    from test_client_access import Fake, identity
    fake = Fake()
    who = identity(first_access={"person": "matt", "scope": PICK, "idem": "first"} if first else None)
    return fake, AccessSession(fake, who, tmp_path / "access.json", "task")


def test_the_first_access_is_taken_up_only_once_signed_and_active(tmp_path):
    fake, s = access_session(tmp_path)
    assert s.first()["status"] == "pending" and fake.handle == "h_original"
    fake.approve("first")
    assert s.first()["adopted"] is True and fake.handle == "h_first"
    asked = len(fake.calls)
    s.first()
    assert len(fake.calls) == asked  # settled: not asked again


@pytest.mark.parametrize("status", ["revoked", "expired"])
def test_a_first_access_that_has_ended_is_not_taken_up(tmp_path, status):
    fake, s = access_session(tmp_path)
    s.first()
    fake.approve("first", status)
    assert "adopted" not in s.first() and fake.handle == "h_original"


def test_what_the_task_adopted_itself_is_never_replaced(tmp_path):
    fake, s = access_session(tmp_path)
    s.request("matt", {**PICK, "budget": 1}, idem="own")
    fake.approve("own")
    s.adopt("root-own")
    s.first()
    assert fake.handle == "h_own" and [c for c in fake.calls if c[1] == "first"] == []


def test_a_declined_first_access_stays_visible_and_isnt_asked_again(tmp_path):
    fake, s = access_session(tmp_path)
    s.first()
    fake.requests["first"]["status"] = "declined"
    assert s.first()["status"] == s.first()["status"] == "declined"
    assert len(fake.calls) == 2


def test_no_pick_means_nothing_is_asked(tmp_path):
    fake, s = access_session(tmp_path, first=False)
    assert s.first() is None and fake.calls == []


def test_a_refusal_ends_the_asking_and_a_busy_gateway_doesnt(tmp_path):
    from purser_client import Denied
    fake, s = access_session(tmp_path)
    count = []

    def refuse(error):
        def request_root(person, scope, *, idem):
            count.append(1)
            raise error
        return request_root
    fake.request_root = refuse(Unavailable("unavailable", "clock_uncertain"))
    for _ in range(2):
        with pytest.raises(Unavailable):
            s.first()
    fake.request_root = refuse(Denied("denied", "out_of_scope"))
    with pytest.raises(Denied):
        s.first()
    assert s.first() is None and len(count) == 3
