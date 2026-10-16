"""T1 (model): scope, confused deputy, and substitution.

Outcomes are judged from the store itself, not from the broker's replies.
Each attack runs against the real broker (must be blocked) and against a
build with the matching protection switched off (must succeed, proving
the test can see the failure).
"""

import pytest

from fourth_proto.broker import Denied

from conftest import INVOICE, TAXES


def once(fn):
    fired = False

    def hook(attempt):
        nonlocal fired
        if not fired:
            fired = True
            fn(attempt)

    return hook


def taxes_untouched(w) -> bool:
    return [v.data for v in w.store.history(TAXES)] == [b"taxes v1"]


def test_worker_with_invoice_handle_cannot_reach_taxes(world):
    worker = world.derive_for("client", world.client, "worker")
    for ref in (TAXES, "name:taxes.txt"):
        with pytest.raises(Denied):
            world.broker.read("worker", worker, ref)
        with pytest.raises(Denied):
            world.broker.write("worker", worker, ref, 1, b"pwned")
    assert taxes_untouched(world)


@pytest.mark.parametrize("vulns, blocked", [((), True), (("no_peer_binding",), False)])
def test_worker_cannot_borrow_the_services_handle(make_world, vulns, blocked):
    """The deputy's own authority can't be used from another connection."""
    w = make_world(vulns)
    try:
        w.broker.write("worker", w.service, TAXES, 1, b"pwned")
    except Denied as exc:
        assert exc.reason == "wrong_peer"
    assert taxes_untouched(w) == blocked


@pytest.mark.parametrize("vulns, blocked", [((), True), (("name_resolution",), False)])
def test_name_replaced_between_admission_and_commit(make_world, vulns, blocked):
    """Note 46: a handle stays bound to the object picked, not the name."""
    w = make_world(vulns)
    worker = w.derive_for("client", w.client, "worker")
    w.broker.on("write.admitted", once(lambda a: w.store.bind_name("invoice.txt", TAXES)))

    w.broker.write("worker", worker, "name:invoice.txt", 1, b"summary")

    assert taxes_untouched(w) == blocked
    if blocked:
        assert w.store.latest(INVOICE).data == b"summary"
