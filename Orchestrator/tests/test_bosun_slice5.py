"""Advertised deadlines and lineage evidence, including operations Bosun did not assign."""

import json
from pathlib import Path
import socket
import threading

import pytest

from bosun.client import Features, Operations, WireClient, decode, encode, receive, transmit
from bosun.inspect import effect_evidence, inspect_run
from bosun.recovery import RecoveryRequired
from bosun.timing import Timing, QUEUE_MARGIN, NETWORK_MARGIN, COORDINATOR_MARGIN, check_waits, run_seconds
from bosun.transport import WorkerProxy
from bosun.channel import RemoteProxy, Frames
from test_bosun_slice4 import flow, observed


class Hello(Operations):
    peer = "test"

    def __init__(self, reply, configured=None):
        self.reply = {"peer": self.peer, "protocol": 1, **reply}
        self.configured_effect_seconds = configured

    def call(self, op, handle, args):
        assert op == "hello"
        return self.reply


def test_advertised_timing_and_fallback():
    c = Hello({"features": ["effect_seconds"], "effect_seconds": {"http.send": 400, "mail.send": 2}})
    c.negotiate()
    assert c.timing.bounds["http.send"] == 400
    assert c.timing.effect_wait("http.send") > 400 + QUEUE_MARGIN
    assert c.timing.worker_wait(3) > c.timing.step_seconds("analyst_a", 3)
    assert c.timing.source == "Purser authenticated hello"
    old = Hello({"features": [], "effect_seconds": {"http.send": 1}}, {"http.send": 80, "mail.send": 60})
    old.negotiate()
    assert old.timing.bounds == {"http.send": 80, "mail.send": 60}
    assert "fallback" in old.timing.source
    legacy = Hello({"features": []})
    legacy.negotiate()
    assert legacy.timing.bounds["mail.send"] == 60
    assert "configuration unavailable" in legacy.timing.source


@pytest.mark.parametrize("bounds", [None, {}, {"http.send": True, "mail.send": 1},
    {"http.send": float("inf"), "mail.send": 1}, {"http.send": float("nan"), "mail.send": 1},
    {"http.send": 0, "mail.send": 1}, {"http.send": 1, "mail.send": -1}])
def test_bad_advertised_timing_is_refused(bounds):
    with pytest.raises(ValueError, match="effect_seconds"):
        Hello({"features": ["effect_seconds"], "effect_seconds": bounds}).negotiate()


def test_work_cap_uses_both_phases_and_client_margins():
    assert run_seconds(6) == 3556
    with pytest.raises(ValueError, match="4576 s; configured cap is 3600 s"):
        run_seconds(8)
    assert Timing({"http.send": 10, "mail.send": 1}).run_seconds(8) < 3600


def test_wait_order_requires_the_queue_margin():
    with pytest.raises(ValueError, match="QUEUE_MARGIN"):
        check_waits(180, 180, 4000)


def test_resume_rechecks_work_cap_without_renewing_authority(lab):
    from dataclasses import asdict
    from bosun.client import canonical
    service, ledger, engine, config, _ = lab()
    old = {**asdict(config), "model_endpoint": "POST https://model.example.test/generate", "model_calls": 8}
    with ledger.transaction() as db:
        db.execute("UPDATE runs SET config=?", (canonical(old),))
    grants = len(service.grants)
    assert engine.advance("test")["state"] == "paused"
    assert "4576 s; configured cap is 3600 s" in engine.last_pause
    assert len(service.grants) == grants


def test_wire_effect_wait_follows_hello(monkeypatch):
    import bosun.client as wire
    client = WireClient("unused:1", "unused", "test", bytes([1]) * 32)
    class Socket:
        def settimeout(self, seconds):
            self.timeout = seconds
    client.sock = Socket()
    client.challenge = bytes(32)
    sent = []
    monkeypatch.setattr(wire, "transmit", lambda sock, frame: sent.append(json.loads(frame["req"])))
    def answer(sock):
        req = sent[-1]
        result = ({"peer": "test", "protocol": 1, "features": ["effect_seconds"],
                   "effect_seconds": {"http.send": 400, "mail.send": 500, "dispatch.send": 100}}
                  if req["op"] == "hello" else {"status": "accepted"})
        return {"re": req["id"], "ok": True, "result": result}
    monkeypatch.setattr(wire, "receive", answer)
    client.negotiate()
    for op, bound in [("http.send", 400), ("mail.send", 500), ("dispatch.send", 100)]:
        client.call(op, "handle", {})
        assert client.sock.timeout == bound + QUEUE_MARGIN + NETWORK_MARGIN


@pytest.mark.parametrize("remote", [False, True])
@pytest.mark.parametrize("operation", ["compute", "http.send"])
def test_coordinator_wait_covers_whole_negotiated_assignment(remote, operation):
    parent, child = socket.socketpair()
    proxy = RemoteProxy("test") if remote else WorkerProxy(None, parent, "test")
    if remote:
        proxy.attach(Frames(parent))
    def peer():
        link = Frames(child) if remote else None
        try:
            for _ in range(3 if remote else 2):
                req = link.receive() if link else receive(child)
                result = ({"peer": "test", "protocol": 1, "features": ["effect_seconds"],
                           "effect_seconds": {"http.send": 400, "mail.send": 1}}
                          if req["op"] == "hello" else {"assigned": 1} if req["op"] == "assign" else {})
                reply = {"re": req["id"], "result": result}
                link.send(reply) if link else transmit(child, reply)
        finally:
            child.close()
    thread = threading.Thread(target=peer)
    thread.start()
    try:
        proxy.negotiate()
        proxy.bind({"run": "run", "role": "analyst_a", "generation": 1, "model": {"calls": 3}})
        if operation == "compute":
            proxy.compute("write")
            assert parent.gettimeout() == 3 * (400 + QUEUE_MARGIN + NETWORK_MARGIN + 30) + 30 + COORDINATOR_MARGIN
        else:
            proxy.call("http.send", "model", {})
            assert parent.gettimeout() == 400 + QUEUE_MARGIN + NETWORK_MARGIN + COORDINATOR_MARGIN
    finally:
        parent.close()
        thread.join(timeout=3)
    assert not thread.is_alive()


def test_model_lab_declares_full_phase_bounds_and_rejects_eight_calls(flow, tmp_path):
    from bosun.lab import DemoLab
    from test_bosun_model import KEY, MODEL
    engine, lab, _, _ = flow()
    cfg = json.loads(lab.config_path.read_text())
    assert cfg["effect_seconds"]["http.send"] == 180
    assert engine.timing.bounds["http.send"] == 180
    assert engine.workers["analyst_a"].timing.bounds["http.send"] == 180
    bad = tmp_path / "too-long.json"
    bad.write_text(json.dumps({"api_key": KEY, "model": MODEL, "calls": 8}))
    with pytest.raises(ValueError, match="4576 s; configured cap is 3600 s"):
        DemoLab(tmp_path / "not-started", Path(__file__).resolve().parents[2] / "gateway", model_config=bad)
    assert not (tmp_path / "not-started").exists()


def test_mac_kit_republishes_timing_without_new_dependencies(tmp_path):
    from bosun.easy import publish_kit
    publish_kit(tmp_path)
    timing = tmp_path / "kit" / "bosun" / "timing.py"
    assert "class Timing" in timing.read_text()
    timing.write_text("old version")
    publish_kit(tmp_path)
    assert "class Timing" in timing.read_text()
    start = (tmp_path / "kit" / "start.sh").read_text()
    assert "pip install --quiet cryptography" in start


def paused(flow, *, vulnerabilities=()):
    engine, lab, model, config = flow(vulnerabilities=vulnerabilities)
    assert engine.coordinator.features.lineage_view, "Purser step 24 is required"
    def wait(*args):
        raise RecoveryRequired("worker paused")
    engine._compute = wait
    assert engine.advance("slice4")["state"] == "paused"
    handles = json.loads(engine.ledger.one("SELECT handles FROM attempts WHERE step='analyst_a'")["handles"])
    return engine, lab, model, config, handles


def extra_effect(lab, handles, config, *, write=False):
    # Independent attack connection using only this fixture worker's key.
    own = json.loads((lab.directory.parent / "workers" / "analyst_a" / "identity.json").read_text())
    client = WireClient(own["address"], own["pin"], own["peer"], decode(own["key"]))
    try:
        client.negotiate()
        if write:
            return client.write(handles["write"], "draft-a", 1, encode(b"unassigned output"), idem="unassigned-write")
        return client.call("http.send", handles["model"], {"method": "POST",
            "url": config.model_endpoint.split(" ", 1)[1], "body": encode(b'{}'),
            "headers": {"content-type": "application/json"}, "idem": "unassigned-model-call"})
    finally:
        client.close()


@pytest.mark.parametrize("vulnerable", [False, True])
def test_lineage_unassigned_uncertainty_blocks_replacement(flow, vulnerable):
    switches = ["known_effects_only"] if vulnerable else []
    engine, lab, model, config, handles = paused(flow, vulnerabilities=switches)
    got = extra_effect(lab, handles, config)
    assert got["status"] == "uncertain" and len(model.calls) == 1
    before = engine.ledger.db.total_changes
    evidence = inspect_run(engine.ledger, engine.coordinator, "slice4", vulnerabilities=switches)["effects"]
    assert engine.ledger.db.total_changes == before
    assert bool(evidence["unresolved"]) is not vulnerable
    if not vulnerable:
        fact = evidence["unresolved"][0]
        assert fact["idem"] == "unassigned-model-call" and fact["assignment"] == "unassigned"
        assert fact["reservation"] == "held" and fact["source"] == "Purser effects.list"
        with pytest.raises(RecoveryRequired, match="unresolved"):
            engine.replace("slice4", "analyst_a")
    else:
        engine.replace("slice4", "analyst_a")
    assert engine.ledger.one("SELECT generation FROM steps WHERE name='analyst_a'")["generation"] == (2 if vulnerable else 1)
    stopped = engine.stop("slice4")["inspection"]
    assert stopped["effects"]["unresolved"][0]["reservation"] == "held"
    assert len(model.calls) == 1  # enumeration and stop never resend


def test_lineage_unassigned_write_under_run_is_not_a_verified_artifact(flow):
    engine, lab, _, config, handles = paused(flow)
    extra_effect(lab, handles, config, write=True)
    assert len(observed(lab)) == 2
    snapshot = inspect_run(engine.ledger, engine.coordinator, "slice4")
    fact = next(e for e in snapshot["effects"]["settled"] if e.get("idem") == "unassigned-write")
    assert fact["op"] == "obj.write" and fact["status"] == "published"
    assert fact["assignment"] == "unassigned" and fact["reservation"] is None
    assert snapshot["artifacts"] == []


def test_lineage_live_limits_pagination_and_revoked_access(flow):
    engine, _, _, config = flow()
    assert engine.advance("slice4")["state"] == "complete"
    calls = []
    original = engine.coordinator.effects
    def one_page(handle, *, after=None, limit=100):
        calls.append((handle, after))
        return original(handle, after=after, limit=1)
    engine.coordinator.effects = one_page
    before = engine.ledger.db.total_changes
    snapshot = inspect_run(engine.ledger, engine.coordinator, "slice4")
    assert len(snapshot["effects"]["accepted"]) == 5
    assert len(snapshot["effects"]["settled"]) == 3
    assert all(e["assignment"] == "assigned" for key in ("accepted", "settled") for e in snapshot["effects"][key])
    assert not snapshot["effects"]["unavailable"] and any(after for _, after in calls)
    assert engine.ledger.db.total_changes == before
    assert snapshot["lineage"]["chain"] == ["demo-person"]
    assert all(step["handles"] for step in snapshot["steps"])
    assert all(h["source"] == "Purser handle.tree" and "last_limits" not in h
               for step in snapshot["steps"] for h in step["handles"])
    assert any(g["holder"] == engine.workers["analyst_a"].peer and g["sends_left"] == 0
               for g in snapshot["lineage"]["grants"] if "http" in g["ops"])
    tokens = [value for a in engine.ledger.all("SELECT handles FROM attempts") for value in json.loads(a["handles"]).values()]
    assert all(token not in json.dumps(snapshot) for token in tokens)
    engine.stop("slice4")
    engine.coordinator.revoke(config.parent)
    stopped = inspect_run(engine.ledger, engine.coordinator, "slice4")
    assert all(g["status"] == "revoked" for g in stopped["lineage"]["grants"])
    assert len(stopped["effects"]["accepted"]) == 5


def test_lineage_missing_feature_keeps_labeled_fallback(flow):
    from dataclasses import replace
    engine, _, _, _ = flow()
    engine.advance("slice4")
    engine.coordinator.features = replace(engine.coordinator.features, lineage_view=False)
    snapshot = inspect_run(engine.ledger, engine.coordinator, "slice4")
    assert "lineage" not in snapshot and snapshot["limits"]
    assert any("may be stale" in h["source"] for step in snapshot["steps"] for h in step["handles"])
    assert len(snapshot["effects"]["accepted"]) == 5


def test_lineage_invalid_cursor_fails_closed(flow):
    engine, _, _, _, _ = paused(flow)
    calls = []
    def invalid(handle, **args):
        calls.append(handle)
        return {"effects": [], "next": "non-progressing"}
    engine.coordinator.effects = invalid
    evidence = effect_evidence(engine.ledger, engine.coordinator, "slice4", "analyst_a")
    assert evidence["unavailable"] and len(calls) == 2
    with pytest.raises(RecoveryRequired, match="unresolved"):
        engine.replace("slice4", "analyst_a")
