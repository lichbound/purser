"""Deadline, replacement and inspector attacks against the real gateway."""

import json
from pathlib import Path
import subprocess
import sys

import pytest

from bosun.client import PurserError, WireClient, decode, encode
from bosun.inspect import effect_evidence, inspect_run
from bosun.lab import DemoLab
from bosun.ledger import Ledger
from bosun.recovery import RecoveryRequired
from bosun.timing import check_waits, run_seconds, step_seconds
from bosun.transport import launch_workers
from bosun.workflow import MAX_ATTEMPTS, Report, Workflow
from test_bosun_model import FakeGemini, KEY, MODEL


@pytest.fixture
def flow(tmp_path):
    opened = []

    def make(*, vulnerabilities=(), mode="normal", calls=2):
        root = tmp_path / str(len(opened))
        root.mkdir()
        model = FakeGemini(mode=mode)
        cfg = root / "synthetic-model.json"
        cfg.write_text(json.dumps({"api_key": KEY, "model": MODEL, "base": model.base, "calls": calls}))
        cfg.chmod(0o600)
        lab = DemoLab(root / "lab", Path(__file__).resolve().parents[2] / "gateway", port=0, model_config=cfg)
        config = json.loads(lab.config_path.read_text())
        client = WireClient(config["address"], config["pin"], config["peer"], decode(config["key"]))
        ledger = Ledger(root / "controller" / "run.sqlite")
        workers = launch_workers(ledger, client, "slice4", config["parent"], root / "workers")
        engine = Workflow(ledger, client, workers, vulnerabilities=vulnerabilities)
        report = Report(config["parent"], model_endpoint=config["model_endpoint"], model_calls=calls)
        engine.create("slice4", report)
        opened.append((engine, workers, ledger, client, lab, model))
        return engine, lab, model, report

    yield make
    for engine, workers, ledger, client, lab, model in reversed(opened):
        for worker in workers.values():
            worker.close()
        ledger.close()
        client.close()
        lab.close()
        model.close()


def observed(lab, object="draft-a"):
    return sorted((lab.directory / "purser" / "store" / "objects" / object).glob("*.data"))


@pytest.mark.parametrize("vulnerable", [False, True])
def test_assignment_lifetime(flow, vulnerable):
    engine, lab, model, config = flow(vulnerabilities=["assignment_lifetime"] if vulnerable else [])
    original = engine._handles

    def short(run, role, generation, inputs, output, root):
        handles = original(run, role, generation, inputs, output, root)
        if role == "analyst_a":
            handles["read"] = engine.coordinator.derive(root, **{"for": engine.workers[role].peer,
                "ops": ["read"], "objects": [config.input_a], "pins": {config.input_a: 1}, "expires_in": 100})["handle"]
        return handles

    engine._handles = short
    got = engine.advance("slice4")
    assert bool(model.calls) is vulnerable
    assert (len(observed(lab)) == 2) is vulnerable
    if not vulnerable:
        assert got["state"] == "paused"
        assert "may need 540 s" in engine.last_pause and "100 s left" in engine.last_pause


def test_duration_and_wait_order(monkeypatch):
    with pytest.raises(ValueError, match="cap is 3600"):
        run_seconds(8)
    assert run_seconds(6) > run_seconds(4) > run_seconds(0)
    assert run_seconds(4) >= 2 * step_seconds("analyst_a", 4) + 300
    for waits in [(180, 90, 1200), (90, 180, 180), (90, 180, 600)]:
        with pytest.raises(ValueError):
            check_waits(*waits)
    import bosun.timing as timing
    monkeypatch.setattr(timing, "RUN_CAP", 100)
    with pytest.raises(ValueError, match="cap is 100"):
        run_seconds(4)


def test_lab_sizes_source_and_refuses_impossible_config(flow, tmp_path):
    engine, lab, _, config = flow(calls=6)
    assert engine.coordinator.describe(config.parent)["expires_in"] > run_seconds(6)
    root = engine._bootstrap("slice4", config)
    assert engine.coordinator.describe(root)["expires_in"] > run_seconds(6) - 5
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"api_key": KEY, "model": MODEL, "calls": 99}))
    with pytest.raises(ValueError, match="model calls"):
        DemoLab(tmp_path / "not-started", Path(__file__).resolve().parents[2] / "gateway", port=0, model_config=bad)
    assert not (tmp_path / "not-started").exists()


@pytest.mark.parametrize("vulnerable", [False, True])
def test_model_allowance_across_replacements(flow, vulnerable):
    engine, lab, model, config = flow(mode="never_finish", vulnerabilities=["model_allowance"] if vulnerable else [])
    # Manual replacements are an attack on the allowance, not a fresh task.
    engine.advance("slice4")
    while engine.ledger.one("SELECT generation FROM steps WHERE name='analyst_a'")["generation"] < MAX_ATTEMPTS:
        engine.replace("slice4", "analyst_a")
        engine.advance("slice4")
    assert (len(model.calls) > config.model_calls) is vulnerable
    if not vulnerable:
        assert len(model.calls) == config.model_calls
    assert len(observed(lab)) == 1
    assert not (lab.directory / "receiver.jsonl").exists()


@pytest.mark.parametrize("vulnerable", [False, True])
def test_automatic_limit(flow, vulnerable):
    engine, _, _, _ = flow(vulnerabilities=["automatic_limit"] if vulnerable else [])
    def pause(*args):
        raise RecoveryRequired("temporary worker problem", retryable=True)
    engine._compute = pause
    assert engine.advance("slice4")["state"] == "paused"
    generation = engine.ledger.one("SELECT generation FROM steps WHERE name='analyst_a'")["generation"]
    assert generation == (MAX_ATTEMPTS if vulnerable else 2)
    # Restart cannot erase the automatic replacement limit.
    restarted = Workflow(engine.ledger, engine.coordinator, engine.workers)
    restarted._compute = pause
    restarted.advance("slice4")
    assert engine.ledger.one("SELECT generation FROM steps WHERE name='analyst_a'")["generation"] == generation


def test_assembler_recovers_once(flow):
    engine, lab, model, _ = flow()
    original = engine._compute
    def sometimes(run, role, generation, *args):
        if role == "assembler" and generation == 1:
            raise RecoveryRequired("temporary assembler problem", retryable=True)
        return original(run, role, generation, *args)
    engine._compute = sometimes
    assert engine.advance("slice4")["state"] == "complete"
    assert engine.ledger.one("SELECT generation FROM steps WHERE name='assembler'")["generation"] == 2
    assert len(observed(lab, "report")) == 2
    assert len((lab.directory / "receiver.jsonl").read_text().splitlines()) == 1


@pytest.mark.parametrize("vulnerable", [False, True])
def test_recovery_uncertain(flow, vulnerable):
    engine, lab, model, config = flow(vulnerabilities=["recovery_uncertain"] if vulnerable else [])
    # Lose the model's response after the service received the request.
    model.delay = 0.3
    original = engine._compute
    def cut(run, role, generation, inputs, output, handles, root):
        if role != "analyst_a" or generation != 1:
            return original(run, role, generation, inputs, output, handles, root)
        engine._assign_worker(run, role, generation, inputs, output, 1, handles)
        # A test-only worker connection discards the response in the gateway's
        # HTTP client timeout path, using a local service configured below.
        saved = json.loads((lab.directory.parent / "workers" / role / "identity.json").read_text())
        probe = WireClient(saved["address"], saved["pin"], saved["peer"], decode(saved["key"]))
        try:
            probe.negotiate()
            # Handler deliberately closes after receipt: acceptance is unknown.
            result = probe.call("http.send", handles["model"], {"method": "POST",
                "url": config.model_endpoint.split(" ", 1)[1], "headers": {"content-type": "application/json"},
                "body": encode(b'{}'), "idem": f"{run}:{role}:{generation}:write:model:1"})
            assert result["status"] == "uncertain"
        finally:
            probe.close()
        raise RecoveryRequired("reply lost", retryable=True)
    # A malformed model request is received, then the stand-in closes without
    # a response. Its request log independently establishes handoff.
    engine._compute = cut
    engine.advance("slice4")
    generation = engine.ledger.one("SELECT generation FROM steps WHERE name='analyst_a'")["generation"]
    assert (generation > 1) is vulnerable
    evidence = effect_evidence(engine.ledger, engine.coordinator, "slice4")
    assert evidence["unresolved"] and evidence["unresolved"][0]["reservation"] == "held"
    assert (len(model.calls) > 1) is vulnerable
    assert len(observed(lab)) == 1
    stopped = engine.stop("slice4")["inspection"]
    assert stopped["effects"]["unresolved"][0]["reservation"] == "held"


@pytest.mark.parametrize("control", ["attempt_limit", "effect_identity", "consumed_result"])
@pytest.mark.parametrize("vulnerable", [False, True])
def test_replacement_rules(flow, control, vulnerable):
    engine, _, _, config = flow(vulnerabilities=[control] if vulnerable else [])
    # Stop scheduling before any work; seed only the ledger condition under attack.
    role = "sender" if control == "effect_identity" else "analyst_a"
    with engine.ledger.transaction() as db:
        if control == "attempt_limit":
            db.execute("UPDATE steps SET generation=? WHERE name=?", (MAX_ATTEMPTS, role))
            db.execute("INSERT INTO attempts(run,step,generation,state) VALUES('slice4',?,?,'ready')", (role, MAX_ATTEMPTS))
        if control == "consumed_result":
            db.execute("UPDATE steps SET state='running' WHERE name='assembler'")
    if vulnerable:
        engine.replace("slice4", role)
        assert engine.ledger.one("SELECT generation FROM steps WHERE name=?", (role,))["generation"] > 1
    else:
        with pytest.raises(ValueError):
            engine.replace("slice4", role)


def test_inspector_read_only_and_stop_evidence(flow):
    engine, lab, model, _ = flow()
    assert engine.advance("slice4")["state"] == "complete"
    before = engine.ledger.db.total_changes
    snapshot = inspect_run(engine.ledger, engine.coordinator, "slice4")
    assert engine.ledger.db.total_changes == before
    assert len(snapshot["artifacts"]) == 3
    assert all(a["written_by"]["peer"] for a in snapshot["artifacts"])
    assert len(snapshot["effects"]["accepted"]) == 5
    assert not snapshot["effects"]["unresolved"]
    assert snapshot["delegation"]
    assert snapshot["model_destination"] == "POST " + model.base + "/v1beta/models/" + MODEL + ":generateContent"
    raw = engine.ledger.path.read_bytes()
    result = subprocess.run([sys.executable, "-m", "bosun.inspect", "--ledger", str(engine.ledger.path),
        "--config", str(lab.config_path), "--run", "slice4"], capture_output=True, text=True, timeout=20)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["state"] == "complete"
    assert engine.ledger.path.read_bytes() == raw
    stopped = engine.stop("slice4")["inspection"]
    assert stopped["state"] == "stopped" and len(stopped["effects"]["accepted"]) == 5
    assert all(a["limits"]["status"] == "revoked" for a in stopped["authority"]
               if "limits" in a and a["name"] != "source" and a["limits"]["ops"])


def test_settled_lost_worker_reply_reuses_publication(flow):
    from bosun.client import ReplyLost
    engine, lab, model, _ = flow()
    proxy = engine.workers["assembler"]
    original = proxy.compute
    def lose(*args, **kwargs):
        original(*args, **kwargs)
        proxy.compute = original
        raise ReplyLost("discard a settled worker response")
    proxy.compute = lose
    assert engine.advance("slice4")["state"] == "complete"
    assert engine.ledger.one("SELECT generation FROM steps WHERE name='assembler'")["generation"] == 1
    assert len(observed(lab, "report")) == 2  # reuse the publication, including its original identity
    assert len(model.calls) == 4
    assert len((lab.directory / "receiver.jsonl").read_text().splitlines()) == 1
