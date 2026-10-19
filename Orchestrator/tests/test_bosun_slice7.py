"""Mail evidence and read-only metrics observed against the real gateway process."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest

from bosun.client import Features, PurserError, WireClient, decode, encode
from bosun.inspect import inspect_run
from bosun.lab import DemoLab
from bosun.ledger import Ledger
from bosun.metrics import effect_history, metrics, run_metrics
from bosun.recovery import RecoveryRequired
from bosun.transport import launch_workers
from bosun.workflow import Report, Workflow
from mail_provider import Provider
from test_bosun_slice4 import flow
from test_bosun_real_gateway import real_gateway


@pytest.fixture
def mail_flow(tmp_path):
    opened = []
    def make(mode="accept", lookup=True, vulnerabilities=()):
        directory = tmp_path / str(len(opened))
        directory.mkdir()
        provider = Provider(directory / "provider", mode=mode, lookup=lookup)
        lab = DemoLab(directory / "lab", Path(__file__).resolve().parents[2] / "gateway",
                      port=0, smtp_config=provider.config)
        cfg = json.loads(lab.config_path.read_text())
        client = WireClient(cfg["address"], cfg["pin"], cfg["peer"], decode(cfg["key"]))
        ledger = Ledger(directory / "controller" / "run.sqlite")
        workers = launch_workers(ledger, client, "mail7", cfg["parent"], directory / "workers")
        engine = Workflow(ledger, client, workers, vulnerabilities=vulnerabilities)
        engine.create("mail7", Report(cfg["parent"], mail_lookup=lookup))
        opened.append((engine, lab, provider))
        return engine, lab, provider
    yield make
    for engine, lab, provider in reversed(opened):
        for worker in engine.workers.values():
            worker.close()
        engine.ledger.close()
        engine.coordinator.close()
        lab.close()
        provider.close()


def test_normal_receipt_and_metrics_read_only(mail_flow):
    engine, lab, provider = mail_flow()
    assert engine.advance("mail7")["state"] == "complete"
    entries = lab.command("journal")["entries"]
    receipt = next(e["receipt"] for e in entries if e["kind"] == "mail_answer")
    assert receipt == "250 2.0.0 queued by Bosun test provider"
    assert len(provider.messages) == 1 and len(provider.submissions) == 1
    assert provider.owner in provider.messages[0]["to"]
    snapshot = inspect_run(engine.ledger, engine.coordinator, "mail7")
    fact = snapshot["effects"]["accepted"][0]
    assert fact["receipt"] == receipt and "coordinator status.get" in fact["receipt_source"]
    assert fact["settlement"] == "accepted by the mail server's reply"
    before = engine.ledger.db.total_changes
    allowed = {"handle.tree", "effects.list", "status.get", "approval.status"}
    original = engine.coordinator.call
    def read_only(op, handle, args):
        assert op in allowed, f"metrics tried to mutate: {op}"
        return original(op, handle, args)
    engine.coordinator.call = read_only
    data = metrics(engine.ledger, engine.coordinator)
    assert engine.ledger.db.total_changes == before
    assert data["completion_rate"]["value"] == 1
    run = data["runs"][0]
    assert run["effects"]["counts"] == {"accepted": 1, "published": 3}
    assert run["outcome"]["wall_seconds"]["value"] > 0
    assert all(s["wall_seconds"]["value"] >= 0 for s in run["outcome"]["steps"])
    assert run["approvals"]["requested"] == 0
    for scope in run["scope"]:
        assert scope["granted"]["source"] == "Purser handle.tree"
        grants = scope["granted"]["before_assignment"][0]["grants"]
        assert all(g["status"] == "active" and g["expires_in"] > 0 for g in grants)
        assert scope["used"]["reads"]["value"] is None
        assert scope["used"]["writes"] == (0 if scope["step"] == "sender" else 1)
        assert scope["used"]["sends"] == (1 if scope["step"] == "sender" else 0)
    # CLI uses a read-only ledger beside the still-open controller and no workers.
    output = subprocess.run([sys.executable, "-m", "bosun.metrics", "--ledger", str(engine.ledger.path),
        "--config", str(lab.config_path)], capture_output=True, text=True, timeout=20)
    assert output.returncode == 0, output.stderr
    assert json.loads(output.stdout)["completion_rate"]["value"] == 1
    assert engine.ledger.db.total_changes == before
    engine.coordinator.call = original
    stopped = engine.stop("mail7")["inspection"]
    assert stopped["effects"]["accepted"][0]["receipt"] == receipt


@pytest.mark.parametrize("mode", ["drop_reply", "lose"])
def test_held_send_and_operator_evidence(mail_flow, mode):
    engine, lab, provider = mail_flow(mode)
    assert engine.advance("mail7")["state"] == "paused"
    assert "waiting for the provider's copy" in engine.last_pause
    assert "reservation held" in engine.last_pause
    assert engine.ledger.summary("mail7")["mail_waiting"] == "waiting for the provider's copy"
    initial = run_metrics(engine.ledger, engine.coordinator, "mail7")
    held = next(e for e in initial["effects"]["items"] if e.get("op") == "mail.send")
    assert held["reservation"] == "held" and held["still_held"]
    assert held["unresolved_observed_seconds"]["value"] >= 0
    assert not provider.searches
    for _ in range(2):
        assert engine.advance("mail7")["state"] == "paused"
    assert len(provider.submissions) == 1 and not provider.searches
    assert len(provider.messages) == (1 if mode == "drop_reply" else 0)
    # The operator, not the coordinator, owns this control operation.
    inspected = lab.reconcile_mail(engine.ledger.path, "mail7")
    assert len(provider.searches) == 1 and provider.opened == ["EXAMINE"]
    logged = json.loads(provider.imap_log.read_text().strip())
    assert bool(logged["hits"]) is (mode == "drop_reply")
    assert len(provider.submissions) == 1
    if mode == "drop_reply":
        accepted = inspected["effects"]["accepted"][0]
        assert accepted["evidence"] == "mailbox_copy" and "provider's copy" in accepted["settlement"]
        assert "receipt" not in accepted
        assert engine.advance("mail7")["state"] == "complete"
        data = run_metrics(engine.ledger, engine.coordinator, "mail7")
        mail = next(e for e in data["effects"]["items"] if e.get("op") == "mail.send")
        assert mail["ever_uncertain"] and not mail["still_held"]
        assert mail["unresolved_observed_seconds"]["value"] >= held["unresolved_observed_seconds"]["value"]
        assert mail["exact_unresolved_seconds"]["value"] is None
        outcomes = [e for e in lab.command("journal")["entries"] if e.get("decision") == mail["decision"] and e["kind"] == "outcome"]
        assert [e["status"] for e in outcomes] == ["uncertain", "accepted"]
        assert outcomes[-1]["evidence"] == "mailbox_copy"
    else:
        assert inspected["effects"]["unresolved"][0]["reservation"] == "held"
        assert engine.advance("mail7")["state"] == "paused"
        stopped = engine.stop("mail7")
        assert stopped["inspection"]["effects"]["unresolved"][0]["reservation"] == "held"
        data = run_metrics(engine.ledger, engine.coordinator, "mail7")
        assert data["outcome"]["status"] == "stopped"
        assert data["after_stop"]["authority_ended"]
        assert data["after_stop"]["still_held_at_stop"][0]["reservation"] == "held"
    assert len(provider.submissions) == 1


def test_no_lookup_and_stop_snapshot_survives_late_evidence(mail_flow):
    engine, lab, provider = mail_flow("drop_reply", lookup=False)
    assert engine.advance("mail7")["state"] == "paused"
    assert "no lookup available" in engine.last_pause
    inspected = lab.reconcile_mail(engine.ledger.path, "mail7")
    assert inspected["effects"]["unresolved"][0]["waiting"] == "no lookup available"
    assert not provider.searches and len(provider.messages) == 1
    assert provider.owner not in provider.messages[0]["to"]


@pytest.mark.parametrize("vulnerable", [False, True])
def test_uncertain_mail_never_gets_new_id(mail_flow, vulnerable):
    engine, lab, provider = mail_flow("drop_reply", vulnerabilities=["uncertain_mail_retry"] if vulnerable else [])
    assert engine.advance("mail7")["state"] == "paused"
    # Observe a compromised sender's gateway connection, so its assignment
    # checker doesn't mask the coordinator protection under test.
    own = json.loads((lab.directory.parent / "workers" / "sender" / "identity.json").read_text())
    probe = WireClient(own["address"], own["pin"], own["peer"], decode(own["key"]))
    probe.negotiate()
    original = engine.workers["sender"].mail
    engine.workers["sender"].mail = probe.mail
    try:
        if vulnerable:
            with pytest.raises(PurserError, match="budget_exhausted"):
                engine.advance("mail7")
        else:
            assert engine.advance("mail7")["state"] == "paused"
        # The gateway independently sees the forbidden new send attempt on the
        # broken coordinator, and still enforces its own shared reservation.
        entries = lab.command("journal")["entries"]
        denials = [e for e in entries if e["kind"] == "deny" and e.get("op") == "send" and e.get("reason") == "budget_exhausted"]
        assert bool(denials) is vulnerable
        assert len(provider.submissions) == 1
    finally:
        probe.close()
        engine.workers["sender"].mail = original


@pytest.mark.parametrize("vulnerable", [False, True])
def test_worker_claimed_receipt_is_not_evidence(mail_flow, vulnerable):
    engine, lab, provider = mail_flow("drop_reply", vulnerabilities=["effect_receipt"] if vulnerable else [])
    original = engine.workers["sender"].mail
    def claimed(handle, **args):
        real = original(handle, **args)
        return {**real, "status": "accepted", "receipt": "250 worker invention", "evidence": "mailbox_copy"}
    engine.workers["sender"].mail = claimed
    def forbidden(*args, **kwargs):
        raise AssertionError("worker status is not independent evidence")
    engine.workers["sender"].status = forbidden
    result = engine.advance("mail7")
    assert (result["state"] == "complete") is vulnerable
    facts = inspect_run(engine.ledger, engine.coordinator, "mail7")["effects"]
    assert not facts["accepted"]
    assert facts["unresolved"][0]["reservation"] == "held"
    assert "receipt" not in facts["unresolved"][0]
    assert len(provider.messages) == 1 and not provider.searches


def test_metrics_replacement_and_model_scope(flow):
    engine, lab, model, _ = flow(calls=3)
    original = engine._compute
    def temporary(run, role, generation, *args):
        if role == "analyst_a" and generation == 1:
            raise RecoveryRequired("worker disconnected", retryable=True)
        return original(run, role, generation, *args)
    engine._compute = temporary
    assert engine.advance("slice4")["state"] == "complete"
    data = run_metrics(engine.ledger, engine.coordinator, "slice4")
    assert data["interventions"]["replacements"].get("automatic") == 1
    assert data["interventions"]["operator_pauses"] == 0
    assert sum(s["used"]["model_calls"] for s in data["scope"]) == len(model.calls)
    assert data["effects"]["counts"]["accepted"] == len(model.calls) + 1
    assert len((lab.directory / "receiver.jsonl").read_text().splitlines()) == 1
    for s in data["scope"][:2]:
        grants = s["granted"]["before_assignment"][0]["grants"]
        assert any("http" in g["ops"] and g["sends_left"] == 3 for g in grants)


def test_metrics_manual_replacement_and_stop_midway(mail_flow):
    engine, lab, provider = mail_flow()
    original = engine._compute
    def pause(*args):
        raise RecoveryRequired("operator intervention required")
    engine._compute = pause
    assert engine.advance("mail7")["state"] == "paused"
    engine.replace("mail7", "analyst_a")
    data = run_metrics(engine.ledger, engine.coordinator, "mail7")
    assert data["interventions"]["replacements"] == {"manual": 1}
    assert data["interventions"]["operator_pauses"] == 1
    engine.stop("mail7")
    data = run_metrics(engine.ledger, engine.coordinator, "mail7")
    assert data["outcome"]["status"] == "stopped"
    assert data["after_stop"]["authority_ended"]
    assert not data["after_stop"]["already_accepted"]
    assert not provider.messages


@pytest.mark.parametrize("decision", ["approve", "deny"])
@pytest.mark.parametrize("real_gateway", ["person_approval"], indirect=True)
def test_metrics_person_approval(tmp_path, real_gateway, decision):
    lab = real_gateway
    if lab["profile"] != "person_approval":
        pytest.skip("signed approval scenario")
    ledger = Ledger(tmp_path / "controller" / "run.sqlite")
    coordinator = lab["clients"]["coordinator"]
    workers = launch_workers(ledger, coordinator, "approval7", lab["parent"], tmp_path / "workers")
    lab["workers"].update(workers)
    try:
        engine = Workflow(ledger, coordinator, workers)
        engine.create("approval7", Report(lab["parent"], recipient="other@example.test"))
        assert engine.advance("approval7")["state"] == "paused"
        aid = ledger.one("SELECT approval FROM steps WHERE name='sender'")["approval"]
        before = run_metrics(ledger, coordinator, "approval7")
        assert before["approvals"]["requested"] == 1 and before["approvals"]["pending"] == 1
        person = lab["clients"]["person"]
        shown = person.call("approval.show", lab["person_root"], {"approval": aid})
        display_sha = hashlib.sha256(shown["display"].encode()).hexdigest()
        message = b"purser-approval-v1\n" + json.dumps([aid, shown["op"], shown["fingerprint"], display_sha,
            "approve" if decision == "approve" else "decline"], separators=(",", ":")).encode()
        person.call("approval.decide", lab["person_root"], {"approval": aid, "approve": decision == "approve",
            "display_sha256": display_sha, "signature": encode(lab["person_key"].sign(message))})
        assert engine.advance("approval7")["state"] == ("complete" if decision == "approve" else "paused")
        after = run_metrics(ledger, coordinator, "approval7")
        assert after["approvals"]["approved"] == (1 if decision == "approve" else 0)
        assert after["approvals"]["denied"] == (1 if decision == "deny" else 0)
        latency = after["approvals"]["items"][0]["request_to_decision_observed_seconds"]
        assert latency["value"] >= 0
        observation = ledger.one("SELECT peer FROM outbox WHERE method='approval_status'")
        assert observation["peer"] == coordinator.peer
        assert lab["receiver_log"].exists() is (decision == "approve")
        journal = lab["command"]("journal")["entries"]
        assert any(e["kind"] == "approval" and e.get("status") == ("approved" if decision == "approve" else "declined") for e in journal)
    finally:
        ledger.close()


def test_metrics_records_recovered_publication(mail_flow):
    from bosun.client import ReplyLost
    engine, lab, provider = mail_flow()
    proxy = engine.workers["assembler"]
    original = proxy.compute
    def lose(*args, **kwargs):
        original(*args, **kwargs)
        proxy.compute = original
        raise ReplyLost("discard settled publication reply")
    proxy.compute = lose
    assert engine.advance("mail7")["state"] == "complete"
    data = run_metrics(engine.ledger, engine.coordinator, "mail7")
    assert data["interventions"]["recoveries"] == 1
    assert data["interventions"]["recovered_commands"] == ["mail7:assembler:1:compute"]
    assert data["interventions"]["operator_pauses"] == 0
    assert len(list((lab.directory / "purser" / "store" / "objects" / "report").glob("*.data"))) == 2
    assert len(provider.messages) == 1


def test_stop_snapshot_keeps_held_state_after_later_settlement(mail_flow):
    engine, lab, provider = mail_flow("drop_reply")
    engine.advance("mail7")
    engine.stop("mail7")
    before = run_metrics(engine.ledger, engine.coordinator, "mail7")
    assert before["after_stop"]["still_held_at_stop"]
    lab.reconcile_mail(engine.ledger.path, "mail7")
    reader = Ledger(engine.ledger.path, read_only=True)
    try:
        after = run_metrics(reader, engine.coordinator, "mail7")
        assert after["after_stop"]["still_held_at_stop"]
        assert not after["after_stop"]["already_accepted"]
        assert not after["after_stop"]["currently_held"]
        assert after["effects"]["counts"]["accepted"] == 1
        mail = next(e for e in after["effects"]["items"] if e.get("op") == "mail.send")
        assert mail["ever_uncertain"] and not mail["still_held"]
        assert mail["unresolved_observed_seconds"]["value"] is None  # settlement never recorded by coordinator
        assert len(provider.submissions) == 1
    finally:
        reader.close()


def test_metrics_legacy_history_and_missing_features_are_unavailable(lab):
    _, ledger, engine, config, _ = lab()
    assert engine.advance("test")["state"] == "complete"
    old = json.loads(ledger.one("SELECT config FROM runs WHERE id='test'")["config"])
    del old["mail_lookup"]
    ledger.db.execute("UPDATE runs SET config=? WHERE id='test'", (json.dumps(old),))
    engine.create("test", config)  # the newly optional display hint is not a new report
    ledger.db.execute("DELETE FROM events")
    data = run_metrics(ledger, engine.coordinator, "test")
    assert data["outcome"]["wall_seconds"]["value"] is None
    assert not data["effects"]["complete"]
    assert not data["interventions"]["history_available"]
    assert data["interventions"]["recoveries"] is None
    assert data["interventions"]["replacements"] is None
    assert all(s["used"]["model_calls"] is None for s in data["scope"])
    assert all(s["granted"]["unavailable"] for s in data["scope"])


def test_metrics_expired_approval(lab):
    from dataclasses import replace
    from test_bosun_slice2 import ALL
    service, ledger, engine, config, _ = lab(ALL)
    with ledger.transaction() as db:
        from dataclasses import asdict
        from bosun.client import canonical
        db.execute("UPDATE runs SET config=?", (canonical(asdict(replace(config, recipient="other@example.test"))),))
    assert engine.advance("test")["state"] == "paused"
    aid = ledger.one("SELECT approval FROM steps WHERE name='sender'")["approval"]
    ledger.record("test", "outbox", "worker-claimed-approval", "done", {
        "method": "approval_status", "peer": engine.workers["sender"].peer,
        "reply": json.dumps({"approval": aid, "status": "approved"})})
    service.now += 301
    data = run_metrics(ledger, engine.coordinator, "test")
    assert data["approvals"]["requested"] == 1 and data["approvals"]["expired"] == 1
    assert data["approvals"]["approved"] is None
    assert data["approvals"]["items"][0]["request_to_decision_observed_seconds"]["value"] is None
    assert not service.deliveries


def test_easy_passes_mail_config_unchanged_and_operator_owns_lookup(tmp_path, monkeypatch):
    import bosun.easy as easy
    calls = []
    mail_config = tmp_path / "synthetic-unread-mail.json"
    mail_config.write_text("must never be read by easy")
    class Lab:
        config_path = tmp_path / "coordinator.json"
        def __init__(self, *args, **kwargs):
            assert kwargs["smtp_config"] == mail_config
            calls.append("operator setup")
        def reconcile_mail(self, ledger, run):
            assert ledger.name == "run.sqlite"
            calls.append("operator lookup")
            return {"effects": {"accepted": []}}
        def close(self):
            calls.append("closed")
    def coordinate(options):
        assert not hasattr(options, "lab") and not hasattr(options, "control")
        calls.append("coordinator")
        return 2
    monkeypatch.setattr(easy, "DemoLab", Lab)
    monkeypatch.setattr(easy, "coordinate", coordinate)
    monkeypatch.setattr(sys, "argv", ["easy", "--share", str(tmp_path / "share"), "--public-host", "127.0.0.1",
        "--no-forwarders", "--smtp-config", str(mail_config), "--model-config", str(tmp_path / "absent.json")])
    assert easy.main() == 2
    assert calls == ["operator setup", "coordinator", "operator lookup", "closed"]
    assert mail_config.read_text() == "must never be read by easy"


def test_current_uncertainty_survives_unavailable_history_lookup(mail_flow):
    from dataclasses import replace
    engine, _, _ = mail_flow("drop_reply")
    engine.advance("mail7")
    engine.coordinator.features = replace(engine.coordinator.features, send_decision=False, status_by_idem=False)
    data = run_metrics(engine.ledger, engine.coordinator, "mail7")
    mail = next(e for e in data["effects"]["items"] if e.get("op") == "mail.send")
    assert mail["ever_uncertain"] and mail["still_held"]
    assert mail["history_unavailable"]


def test_recovery_event_commits_with_outbox_outcome(lab, monkeypatch):
    _, ledger, _, _, _ = lab()
    cid = "test:analyst_a:1:write"
    ledger.command(cid, "test", "analyst_a", "write", {"handle": "synthetic", "args": {}})
    ledger.outcome(cid, "sending")
    original = ledger.record
    def crash(*args, **kwargs):
        raise RuntimeError("crash before recovery event")
    monkeypatch.setattr(ledger, "record", crash)
    with pytest.raises(RuntimeError):
        ledger.outcome(cid, "done", {"version": 2}, recovery="replay")
    assert ledger.one("SELECT state FROM outbox WHERE id=?", (cid,))["state"] == "sending"
    assert not ledger.one("SELECT seq FROM events WHERE kind='outbox' AND state='done'")
    monkeypatch.setattr(ledger, "record", original)
    ledger.outcome(cid, "done", {"version": 2}, recovery="replay")
    assert ledger.one("SELECT state FROM outbox WHERE id=?", (cid,))["state"] == "done"
    assert ledger.one("SELECT subject FROM events WHERE kind='recovery'")["subject"] == cid


def test_worker_cannot_invent_settlement_time():
    def observation(at, method, peer, reply, subject="mail7:sender:1:mail"):
        return {"kind": "outbox", "at": at, "state": "done", "subject": subject,
                "detail": {"method": method, "peer": peer, "reply": json.dumps(reply)}}
    uncertain = observation(1, "mail", "sender", {"status": "uncertain"})
    invented = observation(2, "mail", "sender", {"status": "accepted", "source": "Purser journal through coordinator status.get",
        "entries": [{"kind": "outcome", "decision": "d-mail", "status": "accepted"}]})
    self_corroborated = observation(3, "status", "sender", {
        "entries": [{"kind": "outcome", "decision": "d-mail", "status": "accepted"}]})
    events = [uncertain, invented, self_corroborated]
    assert effect_history(events, "d-mail", uncertain["subject"], "coordinator") == [(1, "uncertain")]
    events.append(observation(4, "status", "coordinator", {
        "entries": [{"kind": "outcome", "decision": "d-mail", "status": "uncertain"},
                    {"kind": "outcome", "decision": "d-mail", "status": "accepted"}]}))
    assert effect_history(events, "d-mail", uncertain["subject"], "coordinator") == [(1, "uncertain"), (4, "accepted")]


def test_easy_reports_a_failed_lookup_and_keeps_the_runs_result(tmp_path, monkeypatch, capsys):
    import bosun.easy as easy
    class Lab:
        config_path = tmp_path / "coordinator.json"
        def __init__(self, *args, **kwargs):
            pass
        def reconcile_mail(self, ledger, run):
            raise TimeoutError("IMAP took too long")
        def close(self):
            pass
    monkeypatch.setattr(easy, "DemoLab", Lab)
    monkeypatch.setattr(easy, "coordinate", lambda options: 0)
    monkeypatch.setattr(sys, "argv", ["easy", "--share", str(tmp_path / "share"), "--public-host", "127.0.0.1",
        "--no-forwarders", "--smtp-config", str(tmp_path / "absent-mail.json"),
        "--model-config", str(tmp_path / "absent.json")])
    assert easy.main() == 0
    out = capsys.readouterr().out
    assert "lookup failed" in out and "Done: check your inbox." in out


def test_a_decision_naming_another_mail_settles_nothing(mail_flow):
    """reconcile_mail checks the decision it's given is this exact mail (peer, ID, content).
    The gateway's answer is made to describe a different, accepted mail, as if the reported
    decision were another one in the lineage: this send must stay held."""
    engine, lab, provider = mail_flow("drop_reply")
    real_status = engine.coordinator.status
    def another_mail(handle, decision=None, idem=None):
        reply = real_status(handle, decision=decision, idem=idem)
        entries = [dict(e) for e in reply["entries"]]
        for e in entries:
            if e.get("kind") == "mail":
                e["mail"] = {**e["mail"], "subject": "Some other mail"}
                entries.append({"id": "d-other", "kind": "outcome", "decision": e["id"], "status": "accepted"})
                break
        return {**reply, "entries": entries}
    engine.coordinator.status = another_mail
    result = engine.advance("mail7")
    assert result["state"] != "complete"
    assert len(provider.messages) == 1  # held, never resent
