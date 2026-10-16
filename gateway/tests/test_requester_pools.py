"""An approved effect counts against the requester's own pools too (D23).

Before D23, an approved send was paid from the approver's budget only
(D19). A worker allowed one send could then get any number of separately
approved sends: its own limit never saw them. The approver still pays;
the requester's limits now count the effect as well.
"""

import pytest

from purser.broker import Denied

from test_approval import ACCT, BOSS, INVOICE, POOL, Office


def denied(fn, *a, **kw):
    with pytest.raises(Denied) as exc:
        fn(*a, **kw)
    return exc.value.reason


def one_send_worker(o):
    """A worker allowed exactly one send of its own."""
    return o.broker.derive("service", o.service, for_peer="worker", ops={"read", "send"},
                           objects={INVOICE}, recipients={ACCT}, max_sends=1, expires_in=1500)


def approved(o, token, body):
    aid = o.ask(body=body, token=token)
    o.decide("person", o.person, aid, True)
    return aid


@pytest.mark.parametrize("vulns, capped", [((), True), (("approver_pays_alone",), False)],
                         ids=["real", "approver_pays_alone"])
def test_separate_approvals_cant_exceed_the_requesters_limit(vulns, capped):
    o = Office(vulns)
    w = one_send_worker(o)
    first = approved(o, w, "First version.")
    second = approved(o, w, "Second version.")
    assert o.send(first, body="First version.", idem="m-1", token=w) == "accepted"
    if capped:
        assert denied(o.send, second, body="Second version.", idem="m-2",
                      token=w) == "budget_exhausted"
        assert len(o.delivered()) == 1
    else:
        assert o.send(second, body="Second version.", idem="m-2", token=w) == "accepted"
        assert len(o.delivered()) == 2  # one send allowed, two delivered


def test_the_approver_still_pays():
    o = Office()
    w = one_send_worker(o)
    before = o.broker.pool(POOL).spent
    o.send(approved(o, w, "Once."), body="Once.", token=w)
    assert o.broker.pool(POOL).spent == before + 1  # the approver's (shared) pool
    own = [p for p in o.broker._grant(o.broker.grant_id(w)).pools if p.startswith("grant:")][0]
    assert o.broker.pool(own).spent == 1  # and the requester's own


def test_a_requester_out_of_budget_gets_no_approved_send_either():
    o = Office()
    w = one_send_worker(o)
    assert o.broker.mail_send("worker", w, to=[ACCT], subject="s", body="b", idem="own") == "accepted"
    aid = approved(o, w, "After the budget ran out.")
    assert denied(o.send, aid, body="After the budget ran out.", token=w) == "budget_exhausted"
    assert o.broker._approval(aid)["status"] == "approved"  # unused, not consumed


def test_a_shared_pool_is_charged_once():
    o = Office()  # the worker's grant shares the person's pool; one effect, one unit
    before = o.broker.pool(POOL).spent
    o.send(approved(o, o.worker, "Shared."), body="Shared.")
    assert o.broker.pool(POOL).spent == before + 1


def test_a_failed_approved_send_releases_both():
    o = Office()
    w = one_send_worker(o)
    o.receiver.mode = "reject"
    assert o.send(approved(o, w, "Bounced."), body="Bounced.", token=w) == "failed"
    own = [p for p in o.broker._grant(o.broker.grant_id(w)).pools if p.startswith("grant:")][0]
    assert (o.broker.pool(own).reserved, o.broker.pool(own).spent) == (0, 0)
    assert (o.broker.pool(POOL).reserved, o.broker.pool(POOL).spent) == (0, 0)


def own_pool(o, w):
    return o.broker.pool(next(p for p in o.broker._grant(o.broker.grant_id(w)).pools
                              if p.startswith("grant:")))


def test_an_uncertain_approved_send_keeps_both_reserved_until_settled():
    o = Office()
    w = one_send_worker(o)
    o.receiver.mode = "lose_ack"
    assert o.send(approved(o, w, "Lost ack."), body="Lost ack.", token=w) == "uncertain"
    assert (own_pool(o, w).reserved, own_pool(o, w).spent) == (1, 0)
    o.receiver.mode = "accept"
    assert [m["status"] for m in o.broker.reconcile()] == ["accepted"]
    assert (own_pool(o, w).reserved, own_pool(o, w).spent) == (0, 1)


def test_a_send_cancelled_at_the_final_check_releases_both():
    from test_t1_scope import once
    o = Office()
    w = one_send_worker(o)
    aid = approved(o, w, "Cancelled.")
    o.broker.on("send.intent", once(lambda _a: o.broker.revoke_grant(w)))
    assert denied(o.send, aid, body="Cancelled.", token=w) == "revoked"
    assert (own_pool(o, w).reserved, own_pool(o, w).spent) == (0, 0)
    assert (o.broker.pool(POOL).reserved, o.broker.pool(POOL).spent) == (0, 0)
