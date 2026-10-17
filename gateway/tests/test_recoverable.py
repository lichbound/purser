"""Recoverable commands: every mutating operation can be found again by its ID.

Bosun's slice 1 found the gaps. After a lost reply, a client couldn't learn
a send's decision, couldn't tell whether a derive or invitation happened,
couldn't get a lost invitation code back, and couldn't see where its
approval stood. Each now has an answer that stays inside the caller's
lineage.
"""

import pytest

from purser.broker import Broker, Denied
from purser.clock import VirtualClock
from purser.journal import Journal
from purser.receiver import FakeReceiver
from purser.store import VersionedStore

from test_approval import ACCT, BOSS, INVOICE, Office


def denied(fn, *a, **kw):
    with pytest.raises(Denied) as exc:
        fn(*a, **kw)
    return exc.value.reason


def mail(o, idem="m-1", who="worker", token=None):
    return o.broker.mail_send(who, token or o.worker, to=[ACCT], subject="Q3", body="Figures.",
                              idem=idem)


# ---- finding a send by its operation ID --------------------------------------

def test_a_send_is_found_by_its_operation_id():
    o = Office()
    mail(o)
    did = o.broker.decision_for(o.worker, "m-1")
    assert did and mail(o) == "accepted" and o.broker.decision_for(o.worker, "m-1") == did
    entries = o.broker.status_for("worker", o.worker, idem="m-1")
    assert [e["kind"] for e in entries] == ["mail", "outcome"] and entries[0]["id"] == did


@pytest.mark.parametrize("vulns, blocked", [((), True), (("status_idem_unscoped",), False)],
                         ids=["real", "status_idem_unscoped"])
def test_a_sibling_cant_look_up_an_operation_id(vulns, blocked):
    """worker2 shares worker's root, so the same ID resolves; the lineage check still applies."""
    o = Office(vulns)
    mail(o)
    if blocked:
        assert denied(o.broker.status_for, "worker2", o.worker2, idem="m-1") == "unknown_decision"
    else:
        assert o.broker.status_for("worker2", o.worker2, idem="m-1")[0]["kind"] == "mail"
    assert denied(o.broker.status_for, "worker2", o.worker2, idem="never-used") == "unknown_decision"


def test_a_write_is_found_by_its_operation_id():
    o = Office()
    o.broker.write("writer", o.writer, INVOICE, 1, b"v2", idem="w-1")
    assert [e["kind"] for e in o.broker.status_for("writer", o.writer, idem="w-1")] == [
        "write", "outcome"]


# ---- issuance -----------------------------------------------------------------

def test_a_derive_repeated_with_its_id_returns_the_same_handle():
    o = Office()
    args = dict(for_peer="worker", ops={"read"}, objects={INVOICE}, expires_in=60, idem="d-1")
    first = o.broker.derive("service", o.service, **args)
    grants = o.broker.db.execute("SELECT count(*) FROM grants").fetchone()[0]
    assert o.broker.derive("service", o.service, **args) == first
    assert o.broker.db.execute("SELECT count(*) FROM grants").fetchone()[0] == grants
    assert denied(o.broker.derive, "service", o.service, **{**args, "ops": {"read", "send"},
                                                            "recipients": {ACCT}}) == "replay_mismatch"


@pytest.mark.parametrize("vulns, blocked", [((), True), (("idem_any_parent",), False)],
                         ids=["real", "idem_any_parent"])
def test_another_grant_cant_replay_an_issuance(vulns, blocked):
    """The person shares the service's root: the same ID mustn't hand it the service's handle."""
    o = Office(vulns)
    args = dict(for_peer="worker", ops={"read"}, objects={INVOICE}, expires_in=60, idem="d-1")
    services = o.broker.derive("service", o.service, **args)
    if blocked:
        assert denied(o.broker.derive, "person", o.person, **args) == "replay_mismatch"
    else:
        assert o.broker.derive("person", o.person, **args) == services  # someone else's token


def test_a_derive_id_survives_a_restart(tmp_path):
    store = VersionedStore()
    store.create(INVOICE, b"v1")

    def broker():
        b = Broker(store, FakeReceiver(), VirtualClock(), Journal(), db_path=tmp_path / "b.db")
        b.register_peer("worker")
        return b
    b = broker()
    root = b.issue_root("service", ops={"read", "derive"}, objects={INVOICE}, expires_in=600)
    first = b.derive("service", root, for_peer="worker", ops={"read"}, objects={INVOICE},
                     expires_in=60, idem="d-1")
    b.db.close()
    b = broker()
    assert b.derive("service", root, for_peer="worker", ops={"read"}, objects={INVOICE},
                    expires_in=60, idem="d-1") == first


def test_an_invitation_id_returns_the_invitation_without_its_code():
    o = Office()
    args = dict(name="helper", ops={"read"}, objects={INVOICE}, expires_in=600, idem="i-1")
    first = o.broker.invite("service", o.service, **args)
    again = o.broker.invite("service", o.service, **args)
    assert again["invite"] == first["invite"] and again["code"] is None and first["code"]


def test_a_reissued_code_replaces_the_old_one():
    o = Office()
    inv = o.broker.invite("service", o.service, name="helper", ops={"read"}, objects={INVOICE},
                          expires_in=600)
    fresh = o.broker.invite_reissue("service", o.service, inv["invite"])
    assert fresh["code"] != inv["code"] and fresh["invite"] == inv["invite"]
    assert denied(o.broker.redeem_invite, inv["code"], b"k" * 32) == "unknown_invite"
    assert o.broker.redeem_invite(fresh["code"], b"k" * 32)["peer"] == "helper"
    assert denied(o.broker.invite_reissue, "service", o.service, inv["invite"]) == "invite_closed"


def test_only_the_inviter_or_above_can_reissue():
    o = Office()
    inv = o.broker.invite("service", o.service, name="helper", ops={"read"}, objects={INVOICE},
                          expires_in=600)
    assert o.broker.invite_reissue("person", o.person, inv["invite"])["code"]  # above: yes
    stranger = o.broker.issue_root("worker2", ops={"derive"}, expires_in=60)
    assert denied(o.broker.invite_reissue, "worker2", stranger, inv["invite"]) == "unknown_invite"


# ---- approvals ------------------------------------------------------------------

def test_an_approval_request_repeated_with_its_id_is_the_same_request():
    o = Office()
    args = {"to": [BOSS], "subject": "Invoice 4471", "body": "Summary attached."}
    first = o.broker.approval_request("worker", o.worker, "mail.send", args, idem="a-1")
    assert o.broker.approval_request("worker", o.worker, "mail.send", args, idem="a-1") == first
    assert denied(o.broker.approval_request, "worker", o.worker, "mail.send",
                  {**args, "body": "Other."}, idem="a-1") == "replay_mismatch"


@pytest.mark.parametrize("vulns, blocked", [((), True), (("approval_status_open",), False)],
                         ids=["real", "approval_status_open"])
def test_the_requester_follows_its_approval(vulns, blocked):
    o = Office(vulns)
    aid = o.ask(to=(BOSS,))
    assert o.broker.approval_status("worker", o.worker, aid)["status"] == "pending"
    o.decide("person", o.person, aid, True)
    assert o.broker.approval_status("worker", o.worker, aid)["status"] == "approved"
    o.send(aid)
    assert o.broker.approval_status("service", o.service, aid)["status"] == "used"
    if blocked:
        assert denied(o.broker.approval_status, "worker2", o.worker2, aid) == "unknown_approval"
    else:
        assert o.broker.approval_status("worker2", o.worker2, aid)["status"] == "used"


def test_an_unanswered_approval_shows_as_expired():
    o = Office()
    aid = o.ask(to=(BOSS,))
    o.clock.advance(301)
    assert o.broker.approval_status("worker", o.worker, aid)["status"] == "expired"


# ---- who wrote a version ---------------------------------------------------------

def test_a_read_says_who_wrote_the_version():
    o = Office()
    assert o.broker.read_attributed("writer", o.writer, INVOICE)["written_by"] is None  # operator
    o.broker.write("writer", o.writer, INVOICE, 1, b"v2")
    got = o.broker.read_attributed("writer", o.writer, INVOICE)
    assert got["written_by"]["peer"] == "writer" and got["written_by"]["decision"]
    assert set(got["written_by"]) == {"decision", "peer"}  # not the delegation chain


def test_an_approved_write_names_the_requester():
    o = Office()
    aid = o.ask_for("obj.write", {"object": "obj-budget", "expect_version": 1,
                                  "data": b"budget v2"}, who="writer", token=o.writer)
    o.decide("person", o.person, aid, True)
    o.broker.write("writer", o.writer, "obj-budget", 1, b"budget v2", approval=aid)
    got = o.broker.read_attributed("person", o.person, "obj-budget")
    assert got["written_by"]["peer"] == "writer"
