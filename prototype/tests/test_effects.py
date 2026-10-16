"""Reads, writes, attribution, and journal capacity."""

import pytest

from fourth_proto.broker import Denied

from world import INVOICE, TAXES


def test_write_publishes_new_version_with_attribution(world):
    worker = world.derive_for("client", world.client, "worker")
    assert world.broker.write("worker", worker, INVOICE, 1, b"invoice v2") == 2
    v = world.store.latest(INVOICE)
    assert v.data == b"invoice v2"
    assert v.attribution["holders"] == ["client", "worker"]
    assert v.attribution["chain"] == [world.broker.grant_id(world.client),
                                      world.broker.grant_id(worker)]
    entries = world.broker.status(v.attribution["decision"])
    assert [e["kind"] for e in entries] == ["write", "outcome"]


def test_read_specific_version(world):
    world.broker.write("client", world.client, INVOICE, 1, b"invoice v2")
    assert world.broker.read("client", world.client, INVOICE, version=1) == (1, b"invoice v1")


def test_stale_write_conflicts(world):
    world.broker.write("client", world.client, INVOICE, 1, b"v2")
    with pytest.raises(Denied) as exc:
        world.broker.write("client", world.client, INVOICE, 1, b"lost update")
    assert exc.value.code == "conflict"
    assert world.store.latest(INVOICE).data == b"v2"


def test_out_of_scope_and_unknown_look_the_same(world):
    for ref in (TAXES, "name:taxes.txt", "obj-does-not-exist"):
        with pytest.raises(Denied) as exc:
            world.broker.read("client", world.client, ref)
        assert exc.value.reason == "out_of_scope"


def test_op_not_granted(world):
    reader = world.derive_for("client", world.client, "worker", ops={"read"})
    with pytest.raises(Denied) as exc:
        world.broker.write("worker", reader, INVOICE, 1, b"x")
    assert exc.value.reason == "op_not_granted"
    assert len(world.store.history(INVOICE)) == 1


def test_full_journal_refuses_effect_before_it_happens(make_world):
    w = make_world(journal_capacity=0)
    with pytest.raises(Denied) as exc:
        w.broker.write("client", w.client, INVOICE, 1, b"unrecorded")
    assert (exc.value.code, exc.value.reason) == ("unavailable", "journal_full")
    assert len(w.store.history(INVOICE)) == 1


def test_write_paused_after_intent_cannot_lose_another_writers_update(world):
    """A second writer slips in while the first is between intent and publish."""
    from test_t1_scope import once
    other = world.derive_for("client", world.client, "worker2")
    results = {}

    def race(_attempt):
        try:
            results["second"] = world.broker.write("worker2", other, INVOICE, 1, b"second")
        except Denied as exc:
            results["second"] = exc.reason

    world.broker.on("write.intent", once(race))
    try:
        results["first"] = world.broker.write("client", world.client, INVOICE, 1, b"first")
    except Denied as exc:
        results["first"] = exc.reason
    history = [v.data for v in world.store.history(INVOICE)]
    # Exactly one of the two writes that both expected version 1 may land.
    assert len(history) == 2, (history, results)
