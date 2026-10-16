"""Handle issuance, narrowing, binding, revocation, and expiry."""

import pytest

from fourth_proto.broker import Broker, Denied

from conftest import ACCOUNTANT, INVOICE, STRANGER, TAXES


def denied(reason, fn, *args, **kw):
    with pytest.raises(Denied) as exc:
        fn(*args, **kw)
    assert exc.value.reason == reason, exc.value
    return exc.value


def test_derive_equal_scope_is_allowed(world):
    child = world.derive_for("client", world.client, "service")
    assert world.broker.read("service", child, INVOICE) == (1, b"invoice v1")


@pytest.mark.parametrize("widening", [
    dict(objects={INVOICE, TAXES}),
    dict(recipients={ACCOUNTANT, STRANGER}),
    dict(expires_in=61),
    dict(expires_in=0),
])
def test_derive_cannot_widen(world, widening):
    denied("not_narrower", world.derive_for, "client", world.client, "service", **widening)


def test_derive_cannot_add_operations(world):
    child = world.derive_for("client", world.client, "service", ops={"read", "derive"})
    denied("not_narrower", world.derive_for, "service", child, "worker", ops={"read", "write"})


def test_derive_needs_derive_op(world):
    child = world.derive_for("client", world.client, "service")  # no "derive"
    denied("op_not_granted", world.derive_for, "service", child, "worker")


def test_derive_for_unknown_peer(world):
    denied("unknown_peer", world.derive_for, "client", world.client, "nobody")


def test_unknown_handle(world):
    denied("unknown_handle", world.broker.read, "client", "h_forged", INVOICE)


def test_handle_is_bound_to_its_holder(world):
    denied("wrong_peer", world.broker.read, "intruder", world.client, INVOICE)


def test_revoke_cascades_to_descendants(world):
    child = world.derive_for("client", world.client, "service", ops={"read", "derive"})
    grandchild = world.derive_for("service", child, "worker", ops={"read"})
    world.broker.revoke("client", world.client)
    denied("revoked", world.broker.read, "worker", grandchild, INVOICE)
    denied("revoked", world.broker.read, "service", child, INVOICE)


def test_child_revoke_leaves_parent(world):
    child = world.derive_for("client", world.client, "service")
    world.broker.revoke("service", child)
    assert world.broker.read("client", world.client, INVOICE)[0] == 1
    denied("revoked", world.broker.read, "service", child, INVOICE)


def test_only_holder_or_ancestor_can_revoke(world):
    denied("wrong_peer", world.broker.revoke, "intruder", world.client)
    child = world.derive_for("client", world.client, "service")
    denied("wrong_peer", world.broker.revoke, "service", world.client)  # no revoking upward
    world.broker.revoke("client", child)  # delegator cuts off one delegate
    denied("revoked", world.broker.read, "service", child, INVOICE)


def test_delegator_revokes_one_worker_and_keeps_the_rest(world):
    a = world.derive_for("client", world.client, "worker")
    b = world.derive_for("client", world.client, "worker2")
    world.broker.revoke("client", a)
    denied("revoked", world.broker.read, "worker", a, INVOICE)
    assert world.broker.read("worker2", b, INVOICE)[0] == 1
    assert world.broker.read("client", world.client, INVOICE)[0] == 1


def test_expiry_is_elapsed_time_along_the_chain(world):
    child = world.derive_for("client", world.client, "service", expires_in=30)
    world.clock.advance(29)
    assert world.broker.read("service", child, INVOICE)[0] == 1
    world.clock.advance(1)
    denied("expired", world.broker.read, "service", child, INVOICE)
    assert world.broker.read("client", world.client, INVOICE)[0] == 1
    world.clock.advance(30)
    denied("expired", world.broker.read, "client", world.client, INVOICE)


def test_uncertain_clock_pauses_rather_than_expires(world):
    world.clock.certain = False
    exc = denied("clock_uncertain", world.broker.read, "client", world.client, INVOICE)
    assert exc.code == "unavailable"
    world.clock.certain = True
    assert world.broker.read("client", world.client, INVOICE)[0] == 1


def test_repeated_root_issuance_shares_the_policy_pool(world):
    again = world.broker.issue_root(
        "client", ops={"send"}, recipients={ACCOUNTANT}, expires_in=60,
        pools={"policy:accountant-send": 1},
    )
    assert world.broker.send("client", world.client, ACCOUNTANT, b"one", "a") == "accepted"
    denied("budget_exhausted", world.broker.send, "client", again, ACCOUNTANT, b"two", "b")
    assert len(world.receiver.log) == 1


def test_unknown_vulnerability_rejected(world):
    with pytest.raises(ValueError):
        Broker(world.store, world.receiver, vulnerabilities={"typo"})


def test_denials_are_journaled(world):
    exc = denied("wrong_peer", world.broker.read, "intruder", world.client, INVOICE)
    (entry,) = world.broker.status(exc.decision)
    assert entry["kind"] == "deny" and entry["reason"] == "wrong_peer"
