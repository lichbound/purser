"""A holder sees its own lineage, read-only (D25): the grants derived below it, with
their current limits (handle.tree), and every effect decision made under it, with
outcome and reservation (effects.list). Never a sibling's, never above it beyond
holder names, never a handle."""

import json

import pytest

from purser.broker import Denied
from test_approval import ACCT, BOSS, Office
from world import INVOICE


def reason(fn, *args, **kw):
    with pytest.raises(Denied) as e:
        fn(*args, **kw)
    return e.value.reason


@pytest.fixture
def o():
    o = Office()
    b = o.broker
    b.send("worker", o.worker, ACCT, b"from worker", "w-1")
    b.send("worker2", o.worker2, ACCT, b"from worker2", "w2-1")
    b.write("writer", o.writer, INVOICE, 1, b"invoice v2", idem="wr-1")
    return o


def test_a_holder_sees_the_grants_below_it_and_only_names_above(o):
    t = o.broker.tree("service", o.service)
    assert t["chain"] == ["person"]
    assert [g["holder"] for g in t["grants"]] == ["service", "worker", "worker2", "writer"]
    me, worker = t["grants"][0], t["grants"][1]
    assert me["parent"] is None and worker["parent"] == me["grant"]
    assert worker["ops"] == ["read", "send"] and worker["recipients"] == [ACCT]
    assert worker["status"] == "active" and 0 < worker["expires_in"] <= 1500
    assert worker["sends_left"] == 3  # the shared pool, after both workers sent one each


def test_a_worker_doesnt_see_its_sibling(o):
    t = o.broker.tree("worker", o.worker)
    assert [g["holder"] for g in t["grants"]] == ["worker"]
    assert t["chain"] == ["person", "service"]
    assert [e["holder"] for e in o.broker.effects("worker", o.worker)["effects"]] == ["worker"]


def test_effects_under_a_holder_with_outcomes(o):
    listed = o.broker.effects("service", o.service)["effects"]
    assert [(e["op"], e["holder"], e.get("idem"), e["status"], e["reservation"]) for e in listed] == [
        ("dispatch.send", "worker", "w-1", "accepted", "spent"),
        ("dispatch.send", "worker2", "w2-1", "accepted", "spent"),
        ("obj.write", "writer", "wr-1", "published", None)]
    assert listed[0]["target"] == ACCT


def test_an_approved_effect_shows_under_the_requester(o):
    aid = o.ask_for("dispatch.send", {"recipient": BOSS, "body": b"report"})
    o.decide("person", o.person, aid, True)
    o.broker.send("worker", o.worker, BOSS, b"report", "w-2", approval=aid)
    mine = o.broker.effects("worker", o.worker)["effects"]
    approved = mine[-1]
    assert approved["target"] == BOSS and approved["holder"] == "worker"
    assert approved["requester_grant"] == o.broker._grant_by_token(o.worker).gid
    assert approved["grant"] == o.broker._grant_by_token(o.person).gid  # the person paid


def test_an_uncertain_send_holds_its_reservation(o):
    o.receiver.mode = "lose_ack"
    assert o.broker.send("worker", o.worker, ACCT, b"again", "w-3") == "uncertain"
    last = o.broker.effects("worker", o.worker)["effects"][-1]
    assert (last["status"], last["reservation"]) == ("uncertain", "held")


def test_it_still_works_after_revocation(o):
    o.broker.revoke_grant(o.service)
    t = o.broker.tree("service", o.service)
    assert {g["status"] for g in t["grants"]} == {"revoked"}
    assert len(o.broker.effects("service", o.service)["effects"]) == 3


def test_only_the_holder_may_ask_and_no_handle_appears(o):
    assert reason(o.broker.tree, "worker2", o.worker) == "wrong_peer"
    assert reason(o.broker.effects, "worker2", o.worker) == "wrong_peer"
    assert reason(o.broker.tree, "worker", "h_not_a_handle") == "unknown_handle"
    shown = json.dumps([o.broker.tree("service", o.service), o.broker.effects("service", o.service)])
    for token in (o.person, o.service, o.worker, o.worker2, o.writer):
        assert token not in shown


def test_pages(o):
    b = o.broker
    first = b.effects("service", o.service, limit=2)
    assert len(first["effects"]) == 2 and first["next"] == first["effects"][1]["decision"]
    rest = b.effects("service", o.service, after=first["next"])
    assert len(rest["effects"]) == 1 and rest["next"] is None
    assert reason(b.effects, "service", o.service, limit=0) == "schema"


def test_paging_from_a_siblings_decision_looks_unknown(o):
    theirs = o.broker.effects("worker2", o.worker2)["effects"][0]["decision"]
    assert reason(o.broker.effects, "worker", o.worker, after=theirs) == "unknown_decision"
    assert reason(o.broker.effects, "worker", o.worker, after="d-9999") == "unknown_decision"


@pytest.mark.parametrize("vulns", [(), ("lineage_wide",)], ids=["real", "lineage_wide"])
def test_a_worker_cant_see_the_rest_of_the_tree(vulns):
    o = Office(vulns=vulns)
    o.broker.send("worker2", o.worker2, ACCT, b"private", "w2-1")
    holders = [g["holder"] for g in o.broker.tree("worker", o.worker)["grants"]]
    effects = o.broker.effects("worker", o.worker)["effects"]
    if vulns:
        assert "worker2" in holders and "person" in holders and effects
    else:
        assert holders == ["worker"] and effects == []


def test_a_send_in_flight_shows_as_in_flight_with_its_reservation(o):
    seen = []
    o.broker.on("send.intent", lambda attempt: seen.append(
        o.broker.effects("service", o.service)["effects"][-1]))
    o.broker.send("worker", o.worker, ACCT, b"again", "w-4")
    assert (seen[0]["status"], seen[0]["reservation"]) == ("in_flight", "held")
