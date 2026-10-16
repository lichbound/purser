"""T8 and T9 across processes: the broker is killed with SIGKILL mid-operation.

The harness pauses the broker at a named point, kills it, and starts a
new broker process on the same state. Outcomes come from the observer
(store files, receiver log), plus the journal and pools for bookkeeping.
"""

import pytest

from lab_setup import ACCOUNTANT, INVOICE, SEND_POOL, b64, ok, reason


def journal(s) -> list[dict]:
    return s.lab.control("journal")["entries"]


def pool(s) -> tuple[int, int]:
    p = s.lab.control("pool", pool=SEND_POOL)
    return p["reserved"], p["spent"]


def every_version_is_attributed(s) -> bool:
    """No published version without a write decision in the journal (note 40)."""
    decisions = {e["id"] for e in journal(s) if e["kind"] == "write"}
    count = len(s.obs.versions(INVOICE))
    return all(s.obs.attribution(INVOICE, n)["decision"] in decisions for n in range(2, count + 1))


def crash_at(s, point, puppet, op, handle, **args):
    s.lab.control("pause.arm", point=point)
    s.p[puppet].start(op, handle, **args)
    assert s.lab.wait_paused()["point"] == point
    s.lab.crash_and_restart()
    return s.lab.control("recovered")["records"]


def write_args(data=b"invoice v2"):
    return dict(object=INVOICE, expect_version=1, data=b64(data))


def send_args(idem="op-1"):
    return dict(recipient=ACCOUNTANT, body=b64(b"report"), idem=idem)


# ---- T9: crashes around a write -------------------------------------------

@pytest.mark.parametrize("point, recovered, published", [
    ("write.admitted", None, False),
    ("write.intent", "not_published", False),
    ("write.published", "published", True),
])
def test_write_crash(setup, point, recovered, published):
    worker = setup.derive("client", setup.client, "worker")
    records = crash_at(setup, point, "worker", "obj.write", worker, **write_args())

    assert [r["status"] for r in records] == ([recovered] if recovered else [])
    assert (setup.obs.versions(INVOICE) == [b"invoice v1", b"invoice v2"]) == published
    assert every_version_is_attributed(setup)

    # The restarted worker retries the same write.
    retry = setup.p["worker"].call("obj.write", worker, **write_args())
    if published:
        assert retry["error"]["code"] == "conflict"  # it already happened; not twice
    else:
        assert ok(retry) == {"version": 2}
    assert setup.obs.versions(INVOICE) == [b"invoice v1", b"invoice v2"]
    assert every_version_is_attributed(setup)


# ---- T9: crashes around a send --------------------------------------------

@pytest.mark.parametrize("point, arrived", [("send.intent", False), ("send.handed", True)])
def test_send_crash_is_uncertain_until_reconciled(setup, point, arrived):
    worker = setup.derive("client", setup.client, "worker")
    records = crash_at(setup, point, "worker", "dispatch.send", worker, **send_args())

    assert [r["status"] for r in records] == ["uncertain"]
    assert pool(setup) == (1, 0)
    assert ok(setup.p["worker"].call("dispatch.send", worker, **send_args())) == {"status": "uncertain"}
    assert len(setup.obs.received()) == int(arrived)  # the retry sent nothing

    (rec,) = setup.lab.control("reconcile")["records"]
    assert rec["status"] == ("accepted" if arrived else "failed")
    assert pool(setup) == ((0, 1) if arrived else (0, 0))
    assert len(setup.obs.received()) == int(arrived)


def test_send_crash_before_intent_reserves_nothing(setup):
    worker = setup.derive("client", setup.client, "worker")
    assert crash_at(setup, "send.admitted", "worker", "dispatch.send", worker, **send_args()) == []
    assert pool(setup) == (0, 0)
    assert ok(setup.p["worker"].call("dispatch.send", worker, **send_args())) == {"status": "accepted"}
    assert len(setup.obs.received()) == 1


# ---- T8: lost acknowledgment across a restart ------------------------------

def test_lost_ack_survives_restart_without_resend_or_refund(setup):
    worker = setup.derive("client", setup.client, "worker")
    setup.lab.receiver_mode("lose_ack")
    assert ok(setup.p["worker"].call("dispatch.send", worker, **send_args())) == {"status": "uncertain"}

    setup.lab.crash_and_restart()
    assert ok(setup.p["worker"].call("dispatch.send", worker, **send_args())) == {"status": "uncertain"}
    assert reason(setup.p["worker"].call("dispatch.send", worker, **send_args("op-2"))) == "budget_exhausted"
    assert pool(setup) == (1, 0)
    assert len(setup.obs.received()) == 1

    (rec,) = setup.lab.control("reconcile")["records"]
    assert rec["status"] == "accepted"
    assert pool(setup) == (0, 1)


# ---- the final check at handoff -------------------------------------------

@pytest.mark.parametrize("vulns, blocked", [((), True), (("no_commit_recheck",), False)],
                         ids=["real", "no_commit_recheck"])
def test_revocation_after_intent_cancels_before_handoff(make_setup, vulns, blocked):
    s = make_setup(vulns)
    worker = s.derive("client", s.client, "worker")
    s.lab.control("pause.arm", point="send.intent")
    s.p["worker"].start("dispatch.send", worker, **send_args())
    s.lab.wait_paused()
    s.lab.control("revoke_grant", handle=s.client)
    s.lab.control("resume")
    s.p["worker"].finish()

    assert (s.obs.received() == []) == blocked
    if blocked:
        assert pool(s) == (0, 0)
        assert any(e.get("status") == "cancelled" for e in journal(s))


# ---- T9: journal capacity -------------------------------------------------

def test_full_journal_refuses_new_effects_but_records_revocation(setup):
    worker = setup.derive("client", setup.client, "worker")
    setup.lab.control("journal.room", entries=0)
    w = setup.p["worker"].call("obj.write", worker, **write_args())
    sd = setup.p["worker"].call("dispatch.send", worker, **send_args())
    assert (w["error"]["reason"], sd["error"]["reason"]) == ("journal_full", "journal_full")

    ok(setup.p["client"].call("handle.revoke", worker))
    assert journal(setup)[-1]["kind"] == "revoke"
    assert setup.obs.versions(INVOICE) == [b"invoice v1"]
    assert setup.obs.received() == []
