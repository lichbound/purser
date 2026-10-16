"""status.get answers only to the lineage that made a decision.

Decision IDs are sequential and appear in error replies, so they are easy
to guess. The journal behind them holds recipients (Bcc included), request
URLs, bounds, and delegation chains: it must not answer a stranger.
"""

import pytest

from purser.broker import Denied

from test_approval import ACCT, BOSS, Office


def denied(fn, *a, **kw):
    with pytest.raises(Denied) as exc:
        fn(*a, **kw)
    return exc.value.reason


def mail_decision(o, who="worker", token=None, bcc=()):
    o.broker.mail_send(who, token or o.worker, to=[ACCT], bcc=list(bcc), subject="Q3",
                       body="Figures attached.", idem="m-1")
    return next(e["id"] for e in o.broker.journal.entries if e["kind"] == "mail")


def test_the_actor_and_those_above_it_can_read_a_decision():
    o = Office()
    did = mail_decision(o)
    for peer, token in (("worker", o.worker), ("service", o.service), ("person", o.person)):
        entries = o.broker.status_for(peer, token, did)
        assert [e["kind"] for e in entries] == ["mail", "outcome"], peer


@pytest.mark.parametrize("vulns, blocked", [((), True), (("open_status",), False)],
                         ids=["real", "open_status"])
def test_a_sibling_or_stranger_cant(vulns, blocked):
    """worker2 shares a parent with worker; person2 is unrelated. Neither may look."""
    o = Office(vulns)
    did = mail_decision(o, bcc=[ACCT])
    for peer, token in (("worker2", o.worker2), ("person2", o.person2)):
        if blocked:
            assert denied(o.broker.status_for, peer, token, did) == "unknown_decision"
        else:
            entry = o.broker.status_for(peer, token, did)[0]
            assert entry["mail"]["bcc"] == [ACCT]  # a Bcc recipient, leaked
            assert entry["holders"] == ["person", "service", "worker"]  # and who delegated


def test_a_missing_id_and_a_forbidden_one_look_the_same():
    o = Office()
    did = mail_decision(o)
    assert denied(o.broker.status_for, "worker2", o.worker2, did) == "unknown_decision"
    assert denied(o.broker.status_for, "worker2", o.worker2, "d-9999") == "unknown_decision"


def test_the_handle_must_be_the_callers():
    o = Office()
    did = mail_decision(o)
    assert denied(o.broker.status_for, "worker2", o.worker, did) == "wrong_peer"
    assert denied(o.broker.status_for, "worker", "made-up", did) == "unknown_handle"


def test_a_revoked_handle_can_still_reconcile():
    o = Office()
    did = mail_decision(o)
    o.broker.revoke("service", o.worker)
    assert [e["kind"] for e in o.broker.status_for("worker", o.worker, did)] == ["mail", "outcome"]


def test_an_approved_effect_is_visible_to_its_requester():
    o = Office()
    aid = o.ask(to=(BOSS,))
    o.decide("person", o.person, aid, True)
    assert o.send(aid) == "accepted"
    did = next(e["id"] for e in o.broker.journal.entries if e["kind"] == "mail")
    assert o.broker.status_for("worker", o.worker, did)[0]["approval"] == aid
    assert o.broker.status_for("person", o.person, did)[0]["approval"] == aid
    assert denied(o.broker.status_for, "worker2", o.worker2, did) == "unknown_decision"


def test_a_denial_is_visible_only_to_the_handle_it_named():
    o = Office()
    with pytest.raises(Denied) as exc:
        o.broker.mail_send("worker", o.worker, to=[BOSS], subject="x", body="y", idem="m-2")
    assert o.broker.status_for("worker", o.worker, exc.value.decision)[0]["reason"] == "out_of_scope"
    assert denied(o.broker.status_for, "worker2", o.worker2, exc.value.decision) == "unknown_decision"
