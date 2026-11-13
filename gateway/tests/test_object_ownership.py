"""D31: documents have owners; people grant only what they own or were shared."""
import copy

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from purser import display
from purser.broker import Broker, Denied
from purser.clock import VirtualClock
from purser.journal import Journal
from purser.receiver import FakeReceiver
from purser.remote import approval_message, person_message, root_message
from purser.store import VersionedStore

TO = "someone@example.test"
CAPS = {"ops": ["read", "write", "send", "derive"], "max_seconds": 3600, "budgets": {"send": 5},
        "envelopes": {p: {"recipients": [TO]} for p in ("matt", "bob", "carol")}}


def office(tmp_path, vulns=()):
    keys = {n: Ed25519PrivateKey.generate() for n in ("matt", "bob", "carol")}
    b = Broker(VersionedStore(), FakeReceiver(), VirtualClock(), Journal(), db_path=tmp_path / "broker.db",
               vulnerabilities=vulns)
    for n, key in keys.items():
        b.register_human(n, key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    b.register_peer("client")
    b.root_requests.caps = copy.deepcopy(CAPS)
    b.create_object("obj-a", b"matt's notes", owner="matt")
    b.create_object("obj-b", b"bob's notes", owner="bob")
    return b, keys


def act(b, keys, person, action, target):
    c = b.person_challenge(person, action, target)
    signature = keys[person].sign(person_message(person, c["nonce"], action, c["target"]))
    return b.person_act(person, c["nonce"], signature)


def share(b, keys, grantor, obj, person, level="read", reshare=False):
    target = {"object": obj, "person": person, "level": level, "reshare": reshare}
    import json
    return act(b, keys, grantor, "share_object", json.dumps(target))["share"]


def revoke(b, keys, person, sid):
    act(b, keys, person, "revoke_share", sid)


def root(b, keys, person, objects, ops=("read",), requester="client", idem="r1", **extra):
    scope = {"ops": sorted(ops), "objects": list(objects), "budget": 1 if "send" in ops else 0,
             "expires_in": 600, **extra}
    rid = b.root_requests.request(requester, person, scope, idem)["request"]
    value = b.root_requests.row(person, rid, person=True)
    digest = display.digest(value["display"])
    b.root_requests.decide(person, rid, True, digest,
                           keys[person].sign(root_message(rid, value["fingerprint"], digest, True)))
    return b.root_requests.status(requester, rid)["handle"]


def reason(fn):
    with pytest.raises(Denied) as exc:
        fn()
    return exc.value.code, exc.value.reason


@pytest.mark.parametrize("vulns", [(), ("object_unowned_roots",)])
def test_a_person_signs_roots_only_over_their_own_documents(tmp_path, vulns):
    b, keys = office(tmp_path, vulns)
    assert b.read("client", root(b, keys, "matt", ["obj-a"]), "obj-a") == (1, b"matt's notes")
    if vulns:
        assert b.read("client", root(b, keys, "bob", ["obj-a"], idem="r2"), "obj-a")[1] == b"matt's notes"
        return
    not_owned = reason(lambda: root(b, keys, "bob", ["obj-a"], idem="r2"))
    unknown = reason(lambda: root(b, keys, "bob", ["obj-nope"], idem="r3"))
    assert not_owned == unknown == ("denied", "out_of_scope")  # existence never leaks


@pytest.mark.parametrize("vulns", [(), ("object_reassign",)])
def test_assigning_owners_never_reassigns(tmp_path, vulns):
    b, _ = office(tmp_path, vulns)
    b.store.create("obj-legacy", b"from before owners")
    assert b.assign_owners("matt") == {"owner": "matt", "objects": ["obj-legacy"]}  # unowned only
    if vulns:
        b.assign_owners("bob", ["obj-a"])
        assert b.objects.owner("obj-a") == "bob"
    else:
        with pytest.raises(ValueError, match="already has an owner"):
            b.assign_owners("bob", ["obj-a"])
        assert b.objects.owner("obj-a") == "matt"
    with pytest.raises(ValueError, match="enrolled person"):
        b.assign_owners("client", ["obj-legacy"])


@pytest.mark.parametrize("vulns", [(), ("object_share_any_grantor",)])
def test_only_an_owner_or_a_permitted_holder_can_share(tmp_path, vulns):
    b, keys = office(tmp_path, vulns)
    if vulns:
        assert share(b, keys, "bob", "obj-a", "carol")
        return
    assert reason(lambda: share(b, keys, "bob", "obj-a", "carol")) == ("denied", "out_of_scope")
    assert reason(lambda: share(b, keys, "bob", "obj-nope", "carol")) == ("denied", "out_of_scope")
    assert reason(lambda: share(b, keys, "matt", "obj-a", "client")) == ("denied", "unknown_person")


@pytest.mark.parametrize("vulns", [(), ("object_share_ignore_reshare",)])
def test_resharing_needs_explicit_permission(tmp_path, vulns):
    b, keys = office(tmp_path, vulns)
    share(b, keys, "matt", "obj-a", "bob", reshare=False)
    if vulns:
        assert share(b, keys, "bob", "obj-a", "carol")
    else:
        assert reason(lambda: share(b, keys, "bob", "obj-a", "carol")) == ("denied", "out_of_scope")
    share(b, keys, "matt", "obj-a", "bob", reshare=True)
    assert share(b, keys, "bob", "obj-a", "carol")  # permitted now


@pytest.mark.parametrize("vulns", [(), ("object_share_widen",)])
def test_a_reshare_is_never_wider(tmp_path, vulns):
    b, keys = office(tmp_path, vulns)
    share(b, keys, "matt", "obj-a", "bob", level="read", reshare=True)
    if vulns:
        share(b, keys, "bob", "obj-a", "carol", level="write")
        handle = root(b, keys, "carol", ["obj-a"], ops=("read", "write"))
        assert b.write("client", handle, "obj-a", 1, b"carol widened it") == 2
    else:
        assert reason(lambda: share(b, keys, "bob", "obj-a", "carol", level="write")) == ("denied", "out_of_scope")
        assert share(b, keys, "bob", "obj-a", "carol", level="read")


@pytest.mark.parametrize("vulns", [(), ("object_skip_commit",)])
def test_revoking_a_share_stops_a_write_at_commit(tmp_path, vulns):
    b, keys = office(tmp_path, vulns)
    sid = share(b, keys, "matt", "obj-a", "bob", level="write")
    handle = root(b, keys, "bob", ["obj-a"], ops=("read", "write"))
    assert b.write("client", handle, "obj-a", 1, b"bob's edit") == 2
    b.on("write.admitted", lambda _: revoke(b, keys, "matt", sid))
    if vulns:
        assert b.write("client", handle, "obj-a", 2, b"after revocation") == 3
    else:
        assert reason(lambda: b.write("client", handle, "obj-a", 2, b"after revocation")) == ("denied", "out_of_scope")
        assert b.store.latest("obj-a").number == 2


@pytest.mark.parametrize("vulns", [(), ("object_skip_commit",)])
def test_revoking_a_share_stops_a_mail_attachment_before_handoff(tmp_path, vulns):
    b, keys = office(tmp_path, vulns)
    sid = share(b, keys, "matt", "obj-a", "bob")
    handle = root(b, keys, "bob", ["obj-a"], ops=("read", "send"), recipients=[TO])
    b.on("send.admitted", lambda _: revoke(b, keys, "matt", sid))
    send = lambda: b.mail_send("client", handle, to=[TO], subject="Notes", body="Attached",
                               attachments=[{"object": "obj-a"}], idem="m1")
    if vulns:
        assert send() == "accepted"
    else:
        assert reason(send) == ("denied", "out_of_scope")
        assert b.receiver.log == []


@pytest.mark.parametrize("vulns", [(), ("object_share_no_cascade",)])
def test_revoking_a_share_ends_every_reshare_below_it(tmp_path, vulns):
    b, keys = office(tmp_path, vulns)
    above = share(b, keys, "matt", "obj-a", "bob", reshare=True)
    share(b, keys, "bob", "obj-a", "carol")
    handle = root(b, keys, "carol", ["obj-a"])
    assert b.read("client", handle, "obj-a")[1] == b"matt's notes"
    revoke(b, keys, "matt", above)
    if vulns:
        assert b.read("client", handle, "obj-a")[1] == b"matt's notes"
    else:
        assert reason(lambda: b.read("client", handle, "obj-a")) == ("denied", "out_of_scope")
        assert b.objects_mine("carol")["received"] == []


@pytest.mark.parametrize("vulns", [(), ("object_revoked_share_live",)])
def test_a_revoked_share_counts_for_nothing(tmp_path, vulns):
    b, keys = office(tmp_path, vulns)
    sid = share(b, keys, "matt", "obj-a", "bob")
    handle = root(b, keys, "bob", ["obj-a"])
    revoke(b, keys, "matt", sid)
    if vulns:
        assert b.read("client", handle, "obj-a")[1] == b"matt's notes"
    else:
        assert reason(lambda: b.read("client", handle, "obj-a")) == ("denied", "out_of_scope")
        assert reason(lambda: root(b, keys, "bob", ["obj-a"], idem="r2")) == ("denied", "out_of_scope")


@pytest.mark.parametrize("vulns", [(), ("object_dynamic_basis",)])
def test_a_new_share_never_revives_a_root_issued_under_a_revoked_one(tmp_path, vulns):
    b, keys = office(tmp_path, vulns)
    first = share(b, keys, "matt", "obj-a", "bob")
    old = root(b, keys, "bob", ["obj-a"])
    revoke(b, keys, "matt", first)
    share(b, keys, "matt", "obj-a", "bob")
    fresh = root(b, keys, "bob", ["obj-a"], idem="r2")
    assert b.read("client", fresh, "obj-a")[1] == b"matt's notes"
    if vulns:
        assert b.read("client", old, "obj-a")[1] == b"matt's notes"
    else:
        assert reason(lambda: b.read("client", old, "obj-a")) == ("denied", "out_of_scope")


@pytest.mark.parametrize("vulns", [(), ("object_leaky_denial",)])
def test_a_lost_share_looks_like_any_other_refusal(tmp_path, vulns):
    b, keys = office(tmp_path, vulns)
    sid = share(b, keys, "matt", "obj-a", "bob")
    handle = root(b, keys, "bob", ["obj-a"])
    revoke(b, keys, "matt", sid)
    lost = reason(lambda: b.read("client", handle, "obj-a"))
    never = reason(lambda: b.read("client", handle, "obj-b"))
    assert (lost == never) is not bool(vulns)


@pytest.mark.parametrize("vulns", [(), ("object_approval_unowned",)])
def test_an_approval_covers_only_what_the_approvers_basis_still_reaches(tmp_path, vulns):
    b, keys = office(tmp_path, vulns)
    sid = share(b, keys, "matt", "obj-a", "bob", level="write")
    bob = root(b, keys, "bob", ["obj-a"], ops=("read", "write", "derive"), requester="bob")
    child = b.derive("bob", bob, for_peer="client", ops={"write"}, objects=(), expires_in=300)
    aid = b.approval_request("client", child, "obj.write",
                             {"object": "obj-a", "expect_version": 1, "data": b"please"})["approval"]
    revoke(b, keys, "matt", sid)
    shown = b.approval_show("bob", bob, aid)
    digest = display.digest(shown["display"])
    decide = lambda: b.approval_decide("bob", bob, aid, True, keys["bob"].sign(
        approval_message(aid, shown["op"], shown["fingerprint"], digest, True)), digest)
    if vulns:
        assert decide()["status"] == "approved"
    else:
        assert reason(decide) == ("denied", "out_of_scope")


def test_roots_from_interim_operator_issuance_keep_earlier_rules(tmp_path):
    b, keys = office(tmp_path)
    handle = b.issue_root("client", ops={"read"}, objects={"obj-a", "obj-b"}, expires_in=300)
    assert b.read("client", handle, "obj-b")[1] == b"bob's notes"  # no signed basis: operator's interim power


def test_shares_and_views_are_private_to_their_people(tmp_path):
    b, keys = office(tmp_path)
    sid = share(b, keys, "matt", "obj-a", "bob", level="write", reshare=True)
    assert b.objects_mine("matt") == {"owned": ["obj-a"], "received": [], "granted": [
        {"share": sid, "object": "obj-a", "person": "bob", "level": "write", "reshare": True}]}
    assert b.objects_mine("bob")["received"] == [
        {"share": sid, "object": "obj-a", "grantor": "matt", "level": "write", "reshare": True}]
    assert reason(lambda: b.objects_mine("client")) == ("denied", "not_a_person")
    assert reason(lambda: revoke(b, keys, "carol", sid)) == ("denied", "unknown_share")
    view = b.objects.operator_view()["objects"]
    assert {o["object"]: o["owner"] for o in view} == {"obj-a": "matt", "obj-b": "bob"}


def test_the_share_display_is_what_the_person_signs(tmp_path):
    b, keys = office(tmp_path)
    c = b.person_challenge("matt", "share_object",
                           '{"reshare": false, "person": "bob", "object": "obj-a", "level": "write"}')
    assert c["target"] == '{"level":"write","object":"obj-a","person":"bob","reshare":false}'
    assert "read and write" in c["display"] and "may not share it further" in c["display"]
    # A signature over a different spelling of the same share is not this action's.
    wrong = keys["matt"].sign(person_message("matt", c["nonce"], "share_object",
                                             '{"reshare": false, "person": "bob", "object": "obj-a", "level": "write"}'))
    assert reason(lambda: b.person_act("matt", c["nonce"], wrong)) == ("denied", "bad_signature")


def test_the_person_helper_lists_documents_and_reports_share_actions(monkeypatch):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "device"))
    import purser_person
    calls = []

    class Gateway:
        def call(self, op, *args, **kwargs):
            calls.append(op)
            if op == "hello":
                return {"ok": True, "result": {"features": ["object_shares"]}}
            if op == "object.mine":
                return {"ok": True, "result": {"owned": ["obj-a"], "received": [], "granted": []}}
            return {"ok": True, "result": {"action": "share_object", "target": "{}", "share": "share-1"}}

    device = purser_person.Device({"peer": "matt"})
    device.gateway = Gateway()
    assert device.get("/objects", {}) == (200, {"owned": ["obj-a"], "received": [], "granted": []})
    device.actions["n1"] = {"nonce": "n1"}
    assert device.post("/act", {"nonce": "n1", "client_data_json": "", "authenticator_data": "",
                                "signature": ""}) == (200, {"ok": True, "message": "Shared as share-1."})
    assert "function documents()" in purser_person.PAGE and "act('share_object'" in purser_person.PAGE


def test_a_read_share_cannot_back_a_root_that_writes(tmp_path):
    b, keys = office(tmp_path)
    share(b, keys, "matt", "obj-a", "bob", level="read")
    assert reason(lambda: root(b, keys, "bob", ["obj-a"], ops=("read", "write"))) == ("denied", "out_of_scope")
    # Read-only scope over the same document is fine; so is write scope that excludes it.
    assert b.read("client", root(b, keys, "bob", ["obj-a"], idem="r2"), "obj-a")[1] == b"matt's notes"
    assert root(b, keys, "bob", ["obj-a"], ops=("read", "write"), idem="r3", writes=[])


@pytest.mark.parametrize("change", ["owner", "level", "reshare"])
def test_every_use_rechecks_the_recorded_basis_against_current_state(tmp_path, change):
    # Ownership, share levels and re-share permission can't change through today's
    # operations; these rows are edited directly to prove each check still holds
    # if a future transfer or migration ever changes them.
    b, keys = office(tmp_path)
    above = share(b, keys, "matt", "obj-a", "bob", level="write", reshare=True)
    below = share(b, keys, "bob", "obj-a", "carol", level="write")
    handle = root(b, keys, "carol", ["obj-a"], ops=("read", "write"))
    owners = root(b, keys, "matt", ["obj-a"], idem="r-owner")  # basis: ownership itself
    assert b.write("client", handle, "obj-a", 1, b"carol's edit") == 2
    with b.lock, b._tx():
        if change == "owner":  # matt no longer owns what bob's share came from
            b.db.execute("UPDATE object_owners SET owner='bob' WHERE object='obj-a'")
        elif change == "level":  # carol's share is now read-only
            b.db.execute("UPDATE object_shares SET level='read' WHERE share=?", (below,))
        else:  # bob may no longer re-share
            b.db.execute("UPDATE object_shares SET reshare=0 WHERE share=?", (above,))
    admitted = []
    b.on("write.admitted", lambda _: admitted.append(1))
    assert reason(lambda: b.write("client", handle, "obj-a", 2, b"again")) == ("denied", "out_of_scope")
    assert admitted == []  # refused at admission, not only at commit
    if change == "owner":
        assert reason(lambda: b.read("client", owners, "obj-a")) == ("denied", "out_of_scope")
    if change == "level":
        assert b.read("client", handle, "obj-a")[1] == b"carol's edit"  # reading still allowed
    else:
        assert reason(lambda: b.read("client", handle, "obj-a")) == ("denied", "out_of_scope")
