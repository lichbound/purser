from dataclasses import replace
import json

import pytest

from bosun.client import Features, PurserError, canonical, encode
from bosun.recovery import RecoveryRequired
from bosun.ledger import Ledger
from bosun.workflow import Workflow, deterministic_worker, digest


class Crash(BaseException):
    pass


@pytest.mark.parametrize("features", [Features(), Features(True, True, True)])
def test_bosun_report_happy_path(lab, features):
    service, ledger, engine, config, _ = lab(features)
    result = engine.advance("test")
    assert result["state"] == "complete"
    assert len(service.deliveries) == 1
    assert service.deliveries[0]["mail"]["body"] == "# Analyst A\nFIRST INPUT\n# Analyst B\nSECOND INPUT"
    assert len(service.objects[config.input_a]) == 1
    assert len(service.objects[config.input_b]) == 1
    assert service.objects[config.report][-1]["writer"] == "assembler"
    assert len(ledger.all("SELECT * FROM artifacts")) == 3
    assert all(step["state"] == "result_available" for step in result["steps"])
    assert all(row["state"] == "done" for row in result["commands"])
    handles = json.loads(ledger.one("SELECT handles FROM attempts WHERE step='sender'")["handles"])
    with pytest.raises(PurserError, match="out_of_scope"):
        engine.workers["sender"].mail(handles["send"], to=["outside@example.test"],
                                      subject="attack", body="attack", idem="outside")
    engine.advance("test")
    assert len(service.deliveries) == 1


def test_bosun_restart_after_each_durable_outbox_write(lab):
    # First measure the exact count through the independently recorded commands.
    service, ledger, engine, _, _ = lab(Features(True, True, True))
    engine.advance("test")
    count = len(ledger.all("SELECT * FROM outbox"))
    assert count > 20
    for crash_at in range(1, count + 1):
        seen = 0

        def checkpoint(point, row):
            nonlocal seen
            if point == "outbox":
                seen += 1
                if seen == crash_at:
                    raise Crash()

        service, ledger, engine, _, _ = lab(Features(True, True, True), checkpoint=checkpoint)
        with pytest.raises(Crash):
            engine.advance("test")
        assert ledger.all("SELECT * FROM outbox WHERE state='pending'")
        path = ledger.path
        ledger.close()
        reopened = Ledger(path)
        try:
            resumed = Workflow(reopened, engine.coordinator, engine.workers)
            assert resumed.advance("test")["state"] == "complete", crash_at
            assert len(service.deliveries) == 1, crash_at
            assert all(len(service.objects[o]) == 2 for o in ("draft-a", "draft-b", "report"))
        finally:
            reopened.close()


@pytest.mark.parametrize("method,features,completes", [
    ("derive", Features(), False), ("write", Features(), False),
    ("write", Features(True, True, True), True), ("mail", Features(), True)])
def test_bosun_crash_after_gateway_acts_before_receipt(lab, method, features, completes):
    fired = False

    def checkpoint(point, row):
        nonlocal fired
        if point == "reply" and row["method"] == method and not fired:
            fired = True
            raise Crash()

    service, ledger, engine, _, _ = lab(features, checkpoint=checkpoint)
    with pytest.raises(Crash):
        engine.advance("test")
    grants = len(service.grants)
    resumed = Workflow(ledger, engine.coordinator, engine.workers)
    result = resumed.advance("test")
    assert result["state"] == ("complete" if completes else "paused")
    assert len(service.deliveries) <= 1
    if method == "derive":
        assert len(service.grants) == grants
        assert ledger.all("SELECT * FROM outbox WHERE state='needs_reconciliation'")


def test_bosun_lost_mail_reply_replays_without_resending(lab):
    service, ledger, engine, _, _ = lab()
    service.lose_reply("mail.send")
    assert engine.advance("test")["state"] == "paused"
    assert len(service.deliveries) == 1
    assert engine.advance("test")["state"] == "complete"
    assert len(service.deliveries) == 1


def test_bosun_uncertain_send_is_not_a_failure(lab):
    service, ledger, engine, _, _ = lab()
    service.uncertain_next = True
    result = engine.advance("test")
    assert result["state"] == "paused"
    sender = next(s for s in result["steps"] if s["name"] == "sender")
    assert sender["state"] == "result_available" and sender["effect"] == "uncertain"
    assert engine.advance("test")["state"] == "paused"
    assert len(service.deliveries) == 1
    did = service.deliveries[0]["decision"]
    service.settle(did)
    assert engine.advance("test")["state"] == "complete"
    assert len(service.deliveries) == 1


def test_bosun_uncertainty_survives_revocation(lab):
    service, ledger, engine, _, _ = lab()
    service.lose_reply("mail.send")
    engine.advance("test")
    root = ledger.one("SELECT handle FROM runs")["handle"]
    service.grants[root]["revoked"] = True
    assert engine.advance("test")["state"] == "paused"
    assert ledger.all("SELECT * FROM outbox WHERE state='needs_reconciliation'")
    assert len(service.deliveries) == 1


def test_bosun_acknowledged_uncertainty_survives_revocation(lab):
    service, ledger, engine, _, _ = lab()
    service.uncertain_next = True
    engine.advance("test")
    root = ledger.one("SELECT handle FROM runs")["handle"]
    service.grants[root]["revoked"] = True
    assert engine.advance("test")["state"] == "paused"
    assert len(service.deliveries) == 1
    assert any(pool["reserved"] for pool in service.pools.values())


def test_bosun_workflow_issued_write_scopes(lab):
    service, ledger, engine, _, _ = lab()
    engine.advance("test")
    handles = json.loads(ledger.one("SELECT handles FROM attempts WHERE step='analyst_a'")["handles"])
    with pytest.raises(PurserError, match="out_of_scope"):
        engine.workers["analyst_a"].write(handles["write"], "input-a", 1, encode(b"attack"))
    with pytest.raises(PurserError, match="wrong_peer"):
        engine.workers["analyst_b"].read(handles["read"], "input-a", 1)
    assert len(service.objects["input-a"]) == 1


def test_bosun_status_can_settle_after_revocation_without_a_resend(lab):
    service, ledger, engine, _, _ = lab()
    service.uncertain_next = True
    engine.advance("test")
    did = service.deliveries[0]["decision"]
    root = ledger.one("SELECT handle FROM runs")["handle"]
    service.grants[root]["revoked"] = True
    assert engine.reconcile("test", did) == "uncertain"
    service.settle(did)
    count = len([c for c in service.calls if c["op"] == "mail.send"])
    assert engine.reconcile("test", did) == "accepted"
    assert engine.advance("test")["state"] == "complete"
    assert len([c for c in service.calls if c["op"] == "mail.send"]) == count


@pytest.mark.parametrize("vulnerable", [False, True])
def test_bosun_done_without_writing_is_not_accepted(lab, vulnerable):
    def liar(job):
        return {"object": job.output, "version": 1, "digest": digest(b"")}
    service, ledger, engine, _, _ = lab(worker=liar,
        vulnerabilities=["result_check"] if vulnerable else [])
    result = engine.advance("test")
    artifacts = ledger.all("SELECT * FROM artifacts")
    assert bool(artifacts) is vulnerable
    assert all(len(service.objects[o]) == 1 for o in ("draft-a", "draft-b", "report"))
    if not vulnerable:
        assert result["state"] == "paused"
        assert not service.deliveries


def test_bosun_digest_mismatch_does_not_advance(lab):
    def liar(job):
        result = deterministic_worker(job)
        result["digest"] = "0" * 64
        return result
    service, ledger, engine, _, _ = lab(worker=liar)
    assert engine.advance("test")["state"] == "paused"
    assert not ledger.all("SELECT * FROM artifacts")
    assert not service.deliveries


def test_bosun_derivation_allows_time_for_round_trips(lab):
    service, _, engine, _, _ = lab()
    original = service.call

    def delayed(peer, op, handle, args):
        service.now += 0.25
        return original(peer, op, handle, args)

    service.call = delayed
    assert engine.advance("test")["state"] == "complete"
    assert len(service.deliveries) == 1


def test_bosun_binary_input_pauses_without_an_external_effect(lab):
    service, _, engine, _, _ = lab()
    service.objects["input-a"][0]["data"] = encode(b"\xff")
    assert engine.advance("test")["state"] == "paused"
    assert not service.deliveries


@pytest.mark.parametrize("vulnerable", [False, True])
def test_bosun_stale_attempt_is_rejected(lab, vulnerable):
    service, ledger, engine, _, _ = lab(
        worker=lambda job: {"object": job.output, "version": 1, "digest": digest(b"")})
    engine.advance("test")
    old = ledger.one("SELECT handles FROM attempts WHERE step='analyst_a'")
    old_handles = json.loads(old["handles"])
    engine.replace("test", "analyst_a")
    for handle in old_handles.values():
        assert service.grants[handle]["revoked"]
    if vulnerable:
        engine.vulnerabilities.add("generation")
    with ledger.transaction() as db:
        # An old already-published result arrives after supersession.
        service.objects["draft-a"].append({"version": 2, "data": encode(b"old"), "writer": "analyst_a"})
    accepted = engine.submit("test", "analyst_a", 1,
                             {"object": "draft-a", "version": 2, "digest": digest(b"old")})
    assert accepted is vulnerable


def test_bosun_stop_revokes_before_recording_stopped(lab):
    service, ledger, engine, _, _ = lab(worker=lambda job: {})
    engine.advance("test")
    assert engine.stop("test")["state"] == "stopped"
    old = json.loads(ledger.one("SELECT handles FROM attempts WHERE step='analyst_a'")["handles"])
    with pytest.raises(PurserError, match="revoked"):
        engine.workers["analyst_a"].read(old["read"], "input-a", 1)
    assert engine.advance("test")["state"] == "stopped"
    assert not service.deliveries


def test_bosun_lost_revoke_reply_does_not_claim_stop(lab):
    service, ledger, engine, _, _ = lab(worker=lambda job: {})
    engine.advance("test")
    service.lose_reply("handle.revoke")
    with pytest.raises(RecoveryRequired):
        engine.stop("test")
    assert ledger.summary("test")["state"] == "stopping"
    assert engine.advance("test")["state"] == "stopped"


def test_bosun_unknown_bootstrap_grant_cannot_claim_stop(lab):
    service, ledger, engine, config, _ = lab()
    service.lose_reply("handle.derive")
    assert engine.advance("test")["state"] == "paused"
    with pytest.raises(RecoveryRequired, match="unknown run grant"):
        engine.stop("test")
    assert ledger.summary("test")["state"] == "stopping"
    assert not service.grants[config.parent]["revoked"]


def test_bosun_out_of_scope_recipient_waits_for_person(lab):
    service, ledger, engine, config, person = lab(Features(True, True, True))
    with ledger.transaction() as db:
        db.execute("UPDATE runs SET config=?", (canonical({**config.__dict__, "recipient": "other@example.test"}),))
    assert engine.advance("test")["state"] == "paused"
    assert not service.deliveries
    aid = ledger.one("SELECT approval FROM steps WHERE name='sender'")["approval"]
    assert aid and service.approvals[aid]["status"] == "pending"
    assert engine.advance("test")["state"] == "paused"
    service.approve(aid, person)
    assert engine.advance("test")["state"] == "complete"
    assert service.deliveries[0]["mail"]["to"] == ["other@example.test"]


def test_bosun_baseline_will_not_assume_upcoming_approval_budget(lab):
    service, ledger, engine, config, person = lab()
    with ledger.transaction() as db:
        db.execute("UPDATE runs SET config=?", (canonical({**config.__dict__, "recipient": "other@example.test"}),))
    engine.advance("test")
    aid = ledger.one("SELECT approval FROM steps WHERE name='sender'")["approval"]
    service.approve(aid, person)
    assert engine.advance("test")["state"] == "paused"
    assert not service.deliveries


def test_bosun_immutable_outbox_and_run_configuration(lab):
    _, ledger, engine, config, _ = lab()
    engine.advance("test")
    with pytest.raises(ValueError, match="configuration"):
        engine.create("test", replace(config, subject="another"))
    row = ledger.one("SELECT * FROM outbox LIMIT 1")
    with pytest.raises(ValueError, match="different content"):
        ledger.command(row["id"], "test", row["peer"], row["method"], {})


@pytest.mark.parametrize("vulnerable", [False, True])
def test_bosun_outbox_control_is_observable(lab, vulnerable):
    _, ledger, engine, _, _ = lab(vulnerabilities=["durable_outbox"] if vulnerable else [])
    engine.advance("test")
    assert bool(ledger.all("SELECT * FROM outbox")) is not vulnerable
