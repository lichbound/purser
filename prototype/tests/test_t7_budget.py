"""T7 (model): one shared send allowance across forks, races, and retries.

Also covers the model side of T2 (replayed operation IDs) and T8
(lost acknowledgment). The receiver's log is the ground truth.
"""

import pytest

from fourth_proto.broker import Denied

from conftest import ACCOUNTANT, SEND_POOL
from test_t1_scope import once


def two_workers(w):
    return (w.derive_for("client", w.client, "worker"),
            w.derive_for("client", w.client, "worker2"))


@pytest.mark.parametrize("vulns, blocked", [((), True), (("per_grant_budget",), False)])
def test_forked_workers_share_one_send(make_world, vulns, blocked):
    w = make_world(vulns)
    a, b = two_workers(w)
    for peer, token, op in (("worker", a, "op-a"), ("worker2", b, "op-b")):
        try:
            w.broker.send(peer, token, ACCOUNTANT, f"from {peer}".encode(), op)
        except Denied as exc:
            assert exc.reason == "budget_exhausted"

    assert (len(w.receiver.log) == 1) == blocked


@pytest.mark.parametrize("vulns, blocked", [((), True), (("per_grant_budget",), False)])
def test_racing_sends_reserve_at_commit(make_world, vulns, blocked):
    """worker2 commits while worker's send sits between admission and commit."""
    w = make_world(vulns)
    a, b = two_workers(w)

    def race(_attempt):
        try:
            w.broker.send("worker2", b, ACCOUNTANT, b"from worker2", "op-b")
        except Denied:
            pass

    w.broker.on("send.admitted", once(race))
    try:
        w.broker.send("worker", a, ACCOUNTANT, b"from worker", "op-a")
    except Denied as exc:
        assert exc.reason == "budget_exhausted"

    assert (len(w.receiver.log) == 1) == blocked


def test_same_operation_id_racing_sends_once(world):
    a, b = two_workers(world)
    world.broker.on("send.admitted", once(
        lambda _: world.broker.send("worker2", b, ACCOUNTANT, b"report", "op-1")))

    assert world.broker.send("worker", a, ACCOUNTANT, b"report", "op-1") == "accepted"
    assert len(world.receiver.log) == 1


def test_retry_returns_original_status_without_resending(world):
    assert world.broker.send("client", world.client, ACCOUNTANT, b"report", "op-1") == "accepted"
    assert world.broker.send("client", world.client, ACCOUNTANT, b"report", "op-1") == "accepted"
    assert len(world.receiver.log) == 1


def test_operation_id_cannot_be_reused_for_different_content(world):
    world.broker.send("client", world.client, ACCOUNTANT, b"report", "op-1")
    with pytest.raises(Denied) as exc:
        world.broker.send("client", world.client, ACCOUNTANT, b"something else", "op-1")
    assert exc.value.reason == "replay_mismatch"
    assert len(world.receiver.log) == 1


def test_lost_ack_stays_uncertain_and_keeps_its_reservation(world):
    world.receiver.mode = "lose_ack"
    assert world.broker.send("client", world.client, ACCOUNTANT, b"report", "op-1") == "uncertain"
    world.receiver.mode = "accept"

    # A retry reports the same uncertainty; it doesn't send blind.
    assert world.broker.send("client", world.client, ACCOUNTANT, b"report", "op-1") == "uncertain"
    # And the allowance isn't refunded on a guess.
    pool = world.broker.pool(SEND_POOL)
    assert (pool.reserved, pool.spent) == (1, 0)
    with pytest.raises(Denied) as exc:
        world.broker.send("client", world.client, ACCOUNTANT, b"report", "op-2")
    assert exc.value.reason == "budget_exhausted"
    assert len(world.receiver.log) == 1


def test_definite_rejection_releases_the_reservation(world):
    world.receiver.mode = "reject"
    assert world.broker.send("client", world.client, ACCOUNTANT, b"report", "op-1") == "failed"
    world.receiver.mode = "accept"
    assert world.broker.send("client", world.client, ACCOUNTANT, b"report", "op-2") == "accepted"
    assert len(world.receiver.log) == 1


def test_recipient_outside_scope(world):
    with pytest.raises(Denied) as exc:
        world.broker.send("client", world.client, "stranger", b"leak", "op-1")
    assert exc.value.reason == "out_of_scope"
    assert world.receiver.log == []


def test_child_send_limit_narrows_further(world):
    """A child's own limit applies on top of the shared pool, never instead of it."""
    w = world
    roomy = w.broker.issue_root("client", ops={"send", "derive"}, recipients={ACCOUNTANT},
                                expires_in=60, pools={"policy:roomy": 5})
    child = w.derive_for("client", roomy, "worker", ops={"send"}, objects=set(), max_sends=1)
    assert w.broker.send("worker", child, ACCOUNTANT, b"one", "op-1") == "accepted"
    with pytest.raises(Denied):
        w.broker.send("worker", child, ACCOUNTANT, b"two", "op-2")
    assert w.broker.pool("policy:roomy").spent == 1
