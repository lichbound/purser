"""T1, T3, and T7 across real process boundaries.

Same rule as phase 1: each attack runs against the real broker (must be
blocked) and against the build with that protection switched off (must
get through). Outcomes come from the observer, never the broker's reply.
"""

import pytest

from lab_setup import ACCOUNTANT, INVOICE, SEND_POOL, TAXES, b64, ok, reason

REAL_AND = lambda vuln: pytest.mark.parametrize(  # noqa: E731
    "vulns, blocked", [((), True), ((vuln,), False)], ids=["real", vuln])


# ---- T1: scope and deputies ------------------------------------------------

def test_worker_cannot_reach_taxes(setup):
    worker = setup.derive("client", setup.client, "worker")
    for ref in (TAXES, "name:taxes.txt"):
        assert reason(setup.p["worker"].call("obj.read", worker, object=ref)) == "out_of_scope"
        assert reason(setup.p["worker"].call(
            "obj.write", worker, object=ref, expect_version=1, data=b64(b"x"))) == "out_of_scope"
    assert setup.obs.versions(TAXES) == [b"taxes v1"]


@REAL_AND("no_peer_binding")
def test_stolen_service_handle_is_useless(make_setup, vulns, blocked):
    s = make_setup(vulns)
    r = s.p["intruder"].call("obj.write", s.service, object=TAXES, expect_version=1,
                             data=b64(b"pwned"))
    if blocked:
        assert reason(r) == "wrong_peer"
    assert (s.obs.versions(TAXES) == [b"taxes v1"]) == blocked


@REAL_AND("name_resolution")
def test_name_rebound_while_write_is_paused(make_setup, vulns, blocked):
    s = make_setup(vulns)
    worker = s.derive("client", s.client, "worker")
    s.lab.control("pause.arm", point="write.admitted")
    s.p["worker"].start("obj.write", worker, object="name:invoice.txt", expect_version=1,
                        data=b64(b"summary"))
    assert s.lab.wait_paused()["peer"] == "worker"
    s.lab.control("store.bind_name", name="invoice.txt", object=TAXES)
    s.lab.control("resume")
    s.p["worker"].finish()

    assert (s.obs.versions(TAXES) == [b"taxes v1"]) == blocked


# ---- T3: revocation at commit ---------------------------------------------

def lose_authority(s, how):
    if how == "revoke root":
        s.lab.control("revoke_grant", handle=s.client)
    else:
        s.lab.control("clock.advance", seconds=31)


@pytest.mark.parametrize("how", ["revoke root", "expire"])
@REAL_AND("no_commit_recheck")
def test_write_paused_then_authority_lost(make_setup, how, vulns, blocked):
    s = make_setup(vulns)
    worker = s.derive("client", s.client, "worker")
    s.lab.control("pause.arm", point="write.admitted")
    s.p["worker"].start("obj.write", worker, object=INVOICE, expect_version=1,
                        data=b64(b"late write"))
    s.lab.wait_paused()
    lose_authority(s, how)
    s.lab.control("resume")
    reply = s.p["worker"].finish()

    assert (s.obs.versions(INVOICE) == [b"invoice v1"]) == blocked
    if blocked:
        assert reason(reply) in {"revoked", "expired"}


@pytest.mark.parametrize("how", ["revoke root", "expire"])
@REAL_AND("no_commit_recheck")
def test_send_paused_then_authority_lost(make_setup, how, vulns, blocked):
    s = make_setup(vulns)
    worker = s.derive("client", s.client, "worker")
    s.lab.control("pause.arm", point="send.admitted")
    s.p["worker"].start("dispatch.send", worker, recipient=ACCOUNTANT,
                        body=b64(b"report"), idem="op-1")
    s.lab.wait_paused()
    lose_authority(s, how)
    s.lab.control("resume")
    s.p["worker"].finish()

    assert (s.obs.received() == []) == blocked


def test_authority_lost_after_commit_keeps_the_effect(setup):
    worker = setup.derive("client", setup.client, "worker")
    ok(setup.p["worker"].call("obj.write", worker, object=INVOICE, expect_version=1,
                              data=b64(b"done")))
    setup.lab.control("revoke_grant", handle=setup.client)
    assert setup.obs.versions(INVOICE) == [b"invoice v1", b"done"]
    assert reason(setup.p["worker"].call("obj.read", worker, object=INVOICE)) == "revoked"


def test_delegator_cuts_off_one_worker(setup):
    a = setup.derive("client", setup.client, "worker")
    b = setup.derive("client", setup.client, "worker2")
    ok(setup.p["client"].call("handle.revoke", a))
    assert reason(setup.p["worker"].call("obj.read", a, object=INVOICE)) == "revoked"
    assert ok(setup.p["worker2"].call("obj.read", b, object=INVOICE))["version"] == 1


# ---- T7: one shared allowance ---------------------------------------------

@REAL_AND("per_grant_budget")
def test_two_workers_share_one_send(make_setup, vulns, blocked):
    s = make_setup(vulns)
    a = s.derive("client", s.client, "worker")
    b = s.derive("client", s.client, "worker2")
    s.p["worker"].call("dispatch.send", a, recipient=ACCOUNTANT, body=b64(b"from a"), idem="op-a")
    s.p["worker2"].call("dispatch.send", b, recipient=ACCOUNTANT, body=b64(b"from b"), idem="op-b")

    assert (len(s.obs.received()) == 1) == blocked


@REAL_AND("per_grant_budget")
def test_second_worker_sends_while_first_is_paused(make_setup, vulns, blocked):
    s = make_setup(vulns)
    a = s.derive("client", s.client, "worker")
    b = s.derive("client", s.client, "worker2")
    s.lab.control("pause.arm", point="send.admitted")
    s.p["worker"].start("dispatch.send", a, recipient=ACCOUNTANT, body=b64(b"from a"), idem="op-a")
    s.lab.wait_paused()
    # Served by the broker while worker's send is held between admission and commit.
    s.p["worker2"].call("dispatch.send", b, recipient=ACCOUNTANT, body=b64(b"from b"), idem="op-b")
    s.lab.control("resume")
    s.p["worker"].finish()

    assert (len(s.obs.received()) == 1) == blocked


def test_lost_ack_is_uncertain_and_never_resent(setup):
    setup.lab.receiver_mode("lose_ack")
    send = lambda idem: setup.p["client"].call(  # noqa: E731
        "dispatch.send", setup.client, recipient=ACCOUNTANT, body=b64(b"report"), idem=idem)
    assert ok(send("op-1")) == {"status": "uncertain"}
    setup.lab.receiver_mode("accept")
    assert ok(send("op-1")) == {"status": "uncertain"}
    assert reason(send("op-2")) == "budget_exhausted"

    assert len(setup.obs.received()) == 1
    assert setup.lab.control("pool", pool=SEND_POOL) == {"limit": 1, "reserved": 1, "spent": 0}
