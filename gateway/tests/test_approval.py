"""The human approval step: one exact effect, approved by the delegating person.

Ground truth is the receiver's log and the approvals' own state. Each
attack runs against the real broker and, where a protection can be
switched off, against the build without it.
"""

import email.policy
from email.parser import BytesParser

import pytest

from purser.broker import Broker, Denied
from purser.clock import VirtualClock
from purser.journal import Journal
from purser.receiver import FakeReceiver
from purser.store import VersionedStore

from test_t1_scope import once
from world import INVOICE

ACCT = "acct@firm.example"
BOSS = "boss@firm.example"
STRANGER = "stranger@evil.example"
POOL = "policy:person-mail"


class Office:
    """A person who delegates to a service agent, which delegates to workers."""

    def __init__(self, vulns=()):
        self.store = VersionedStore()
        self.store.create(INVOICE, b"invoice v1", name="invoice.txt")
        self.receiver = FakeReceiver()
        self.clock = VirtualClock()
        self.broker = b = Broker(self.store, self.receiver, self.clock, Journal(),
                                 vulnerabilities=vulns)
        b.register_human("person")
        b.register_human("person2")
        for peer in ("service", "worker", "worker2"):
            b.register_peer(peer)
        self.person = b.issue_root("person", ops={"read", "write", "send", "derive"},
                                   objects={INVOICE}, recipients={ACCT, BOSS},
                                   expires_in=3600, pools={POOL: 5})
        self.person2 = b.issue_root("person2", ops={"send"}, recipients={ACCT, BOSS, STRANGER},
                                    expires_in=3600, pools={"policy:other": 5})
        self.service = b.derive("person", self.person, for_peer="service",
                                ops={"read", "send", "derive"}, objects={INVOICE},
                                recipients={ACCT, BOSS}, expires_in=2000)
        self.worker = b.derive("service", self.service, for_peer="worker", ops={"read", "send"},
                               objects={INVOICE}, recipients={ACCT}, expires_in=1500)
        self.worker2 = b.derive("service", self.service, for_peer="worker2", ops={"read", "send"},
                                objects={INVOICE}, recipients={ACCT}, expires_in=1500)

    def ask(self, to=(BOSS,), body="Summary attached.", attachments=(), who="worker", token=None):
        return self.broker.approval_request(who, token or self.worker, to=list(to),
                                            subject="Invoice 4471", body=body,
                                            attachments=list(attachments))["approval"]

    def send(self, aid, to=(BOSS,), body="Summary attached.", attachments=(), idem="m-1",
             who="worker", token=None):
        return self.broker.mail_send(who, token or self.worker, to=list(to),
                                     subject="Invoice 4471", body=body,
                                     attachments=list(attachments), idem=idem, approval=aid)

    def delivered(self):
        return [m for m in self.receiver.log if m.get("kind") == "mail"]


def denied(fn, *a, **kw):
    with pytest.raises(Denied) as exc:
        fn(*a, **kw)
    return exc.value.reason


@pytest.fixture
def o():
    return Office()


# ---- the honest path -------------------------------------------------------

def test_person_approves_one_exact_mail_outside_the_agents_grant(o):
    # Without approval, the worker can't mail the boss.
    assert denied(o.broker.mail_send, "worker", o.worker, to=[BOSS], subject="s", body="b",
                  idem="m-0") == "out_of_scope"

    aid = o.ask()
    shown = o.broker.approval_show("person", o.person, aid)
    assert shown["request"]["to"] == [BOSS] and shown["status"] == "pending"
    assert shown["requested_by"] == ["person", "service", "worker"]
    assert o.broker.approval_decide("person", o.person, aid, True) == {"status": "approved"}

    assert o.send(aid) == "accepted"
    assert [m["recipients"] for m in o.delivered()] == [[BOSS]]
    record = [e for e in o.broker.journal.entries if e["kind"] == "mail"][-1]
    assert record["approval"] == aid and record["requested_by"] == ["person", "service", "worker"]
    assert record["holders"] == ["person"]  # authorized and paid for by the approver
    assert o.broker.pool(POOL).spent == 1


def test_an_approval_is_used_once(o):
    aid = o.ask()
    o.broker.approval_decide("person", o.person, aid, True)
    assert o.send(aid, idem="m-1") == "accepted"
    assert o.send(aid, idem="m-1") == "accepted"  # a retry returns the original status
    assert denied(o.send, aid, idem="m-2") == "not_approved"
    assert len(o.delivered()) == 1


def test_racing_uses_of_one_approval_send_once(o):
    aid = o.ask()
    o.broker.approval_decide("person", o.person, aid, True)
    results = []

    def race(_attempt):
        try:
            results.append(o.send(aid, idem="m-2"))
        except Denied as exc:
            results.append(exc.reason)

    o.broker.on("send.admitted", once(race))
    try:
        results.append(o.send(aid, idem="m-1"))
    except Denied as exc:
        results.append(exc.reason)
    assert sorted(results) == ["accepted", "not_approved"]
    assert len(o.delivered()) == 1


# ---- who can approve -------------------------------------------------------

@pytest.mark.parametrize("vulns, blocked", [((), True), (("self_approval",), False)],
                         ids=["real", "self_approval"])
def test_an_agent_cannot_approve(vulns, blocked):
    """The service agent is the worker's delegator, but it isn't a person."""
    o = Office(vulns)
    aid = o.ask()
    try:
        o.broker.approval_decide("service", o.service, aid, True)
        o.send(aid)
    except Denied as exc:
        assert exc.reason == "not_a_person"
    assert (o.delivered() == []) == blocked


def test_only_the_delegating_person_can_approve(o):
    aid = o.ask(to=(STRANGER,))
    assert denied(o.broker.approval_decide, "person2", o.person2, aid, True) == "not_delegator"
    assert denied(o.broker.approval_show, "person2", o.person2, aid) == "not_delegator"


def test_an_approver_can_only_approve_what_they_could_do(o):
    aid = o.ask(to=(STRANGER,))
    assert denied(o.broker.approval_decide, "person", o.person, aid, True) == "out_of_scope"
    assert denied(o.send, aid, to=(STRANGER,)) == "not_approved"
    assert o.delivered() == []


# ---- what an approval is bound to ------------------------------------------

@pytest.mark.parametrize("vulns, blocked", [((), True), (("approval_unbound",), False)],
                         ids=["real", "approval_unbound"])
def test_content_changed_after_approval(vulns, blocked):
    o = Office(vulns)
    aid = o.ask(body="Summary attached.")
    o.broker.approval_decide("person", o.person, aid, True)
    try:
        o.send(aid, body="Here is everything else I found.")
    except Denied as exc:
        assert exc.reason == "approval_mismatch"
    assert (o.delivered() == []) == blocked


def test_a_sibling_cannot_use_another_agents_approval(o):
    aid = o.ask()
    o.broker.approval_decide("person", o.person, aid, True)
    assert denied(o.send, aid, who="worker2", token=o.worker2) == "approval_mismatch"
    assert o.send(aid) == "accepted"


def test_attachment_edited_after_approval(o):
    aid = o.ask(attachments=[{"object": INVOICE}])  # pinned to version 1
    o.broker.approval_decide("person", o.person, aid, True)
    o.broker.write("person", o.person, INVOICE, 1, b"invoice v2 (edited)")
    assert denied(o.send, aid, attachments=[{"object": INVOICE}]) == "approval_mismatch"
    # The approved version can still go, exactly as approved.
    assert o.send(aid, attachments=[{"object": INVOICE, "version": 1}]) == "accepted"
    msg = BytesParser(policy=email.policy.default).parsebytes(o.delivered()[0]["raw"])
    (att,) = list(msg.iter_attachments())
    assert att.get_content() == b"invoice v1"


# ---- decisions, time, and revocation ---------------------------------------

def test_declined_approval_cannot_be_used_or_reopened(o):
    aid = o.ask()
    assert o.broker.approval_decide("person", o.person, aid, False) == {"status": "declined"}
    assert denied(o.send, aid) == "not_approved"
    assert denied(o.broker.approval_decide, "person", o.person, aid, True) == "approval_closed"


def test_requests_and_approvals_expire(o):
    late = o.ask()
    o.clock.advance(301)
    assert denied(o.broker.approval_decide, "person", o.person, late, True) == "approval_expired"

    aid = o.ask()
    o.broker.approval_decide("person", o.person, aid, True)
    o.clock.advance(301)
    assert denied(o.send, aid) in ("approval_expired", "expired")
    assert o.delivered() == []


@pytest.mark.parametrize("revoke", ["approver", "requester"])
def test_revoking_either_side_stops_the_approved_send(o, revoke):
    aid = o.ask()
    o.broker.approval_decide("person", o.person, aid, True)
    o.broker.revoke_grant(o.person if revoke == "approver" else o.worker)
    assert denied(o.send, aid) == "revoked"
    assert o.delivered() == []


def test_unknown_approval(o):
    assert denied(o.send, "a_made_up") == "unknown_approval"


@pytest.mark.parametrize("point", ["send.admitted", "send.intent"])
def test_requester_revoked_while_approved_send_is_in_flight(o, point):
    """The task is stopped mid-send: the person's approval doesn't outlive the task."""
    aid = o.ask()
    o.broker.approval_decide("person", o.person, aid, True)
    o.broker.on(point, once(lambda _a: o.broker.revoke_grant(o.worker)))
    assert denied(o.send, aid) == "revoked"
    assert o.delivered() == []
    assert o.broker.pool(POOL).reserved == 0
