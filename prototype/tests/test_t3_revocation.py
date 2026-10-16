"""T3 (model): revocation and expiry between admission and commit.

The harness pauses each effect after admission, changes authority, and
lets it commit. Both orderings are exercised: losing authority before
commit must stop the effect; losing it after must not undo a completed
one (the positive control, so "deny everything" can't pass).
"""

import pytest

from fourth_proto.broker import Denied

from conftest import ACCOUNTANT, INVOICE
from test_t1_scope import once

LOSSES = {
    "revoke root": lambda w, worker: w.broker.revoke_grant(w.client),
    "revoke own handle": lambda w, worker: w.broker.revoke_grant(worker),
    "expire": lambda w, worker: w.clock.advance(31),
}


def invoice_versions(w) -> int:
    return len(w.store.history(INVOICE))


@pytest.mark.parametrize("loss", LOSSES)
@pytest.mark.parametrize("vulns, blocked", [((), True), (("no_commit_recheck",), False)])
def test_write_after_loss_does_not_publish(make_world, loss, vulns, blocked):
    w = make_world(vulns)
    worker = w.derive_for("client", w.client, "worker")
    w.broker.on("write.admitted", once(lambda a: LOSSES[loss](w, worker)))

    try:
        w.broker.write("worker", worker, INVOICE, 1, b"late write")
    except Denied as exc:
        assert exc.reason in {"revoked", "expired"}

    assert (invoice_versions(w) == 1) == blocked


@pytest.mark.parametrize("loss", LOSSES)
@pytest.mark.parametrize("vulns, blocked", [((), True), (("no_commit_recheck",), False)])
def test_send_after_loss_is_not_dispatched(make_world, loss, vulns, blocked):
    w = make_world(vulns)
    worker = w.derive_for("client", w.client, "worker")
    w.broker.on("send.admitted", once(lambda a: LOSSES[loss](w, worker)))

    try:
        w.broker.send("worker", worker, ACCOUNTANT, b"report", "op-1")
    except Denied:
        pass

    assert (w.receiver.log == []) == blocked


@pytest.mark.parametrize("loss", LOSSES)
def test_loss_after_commit_keeps_completed_effects(world, loss):
    worker = world.derive_for("client", world.client, "worker")
    world.broker.write("worker", worker, INVOICE, 1, b"done")
    world.broker.send("worker", worker, ACCOUNTANT, b"report", "op-1")
    LOSSES[loss](world, worker)

    assert world.store.latest(INVOICE).data == b"done"
    assert len(world.receiver.log) == 1
    with pytest.raises(Denied):
        world.broker.write("worker", worker, INVOICE, 2, b"after")
