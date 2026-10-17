"""Attacks against the worker-owned boundary, with named disabled controls."""

import json

import pytest

from bosun.assignments import WorkerState
from bosun.client import Features, encode
from bosun.demo import setup
from bosun.recovery import RecoveryRequired

ALL = Features.from_names(["object_views", "write_idem", "requester_pools", "command_idem",
    "send_decision", "status_by_idem", "approval_status", "read_attribution", "invite_reissue"])


def policy(tmp_path, vulnerabilities=(), *, features=ALL, broad=None):
    service, coordinator, workers, report, _ = setup(features)
    worker = workers["analyst_a"]
    read = {"for": worker.peer, "ops": ["read"], "objects": ["input-a"], "expires_in": 60}
    write = {"for": worker.peer, "ops": ["write"], "objects": ["draft-a"], "expires_in": 60}
    if features.object_views:
        read["pins"] = {"input-a": 1}
        write["writes"] = ["draft-a"]
    if broad == "objects":
        write["objects"].append("input-a")
        write["writes"].append("input-a")
    if broad == "send":
        write["ops"].append("send")
        write["recipients"] = [report.recipient]
    assignment = {"run": "test", "role": "analyst_a", "generation": 1,
        "handles": {"read": coordinator.derive(report.parent, **read)["handle"],
                    "write": coordinator.derive(report.parent, **write)["handle"]},
        "inputs": [["input-a", 1]], "output": "draft-a", "base": 1,
        "idem": "test:analyst_a:1:write", "recipients": [report.recipient],
        "recipient": report.recipient, "subject": "test"}
    state = WorkerState(tmp_path, worker, vulnerabilities=vulnerabilities)
    return service, coordinator, report, state, assignment


def context(a):
    return {n: a[n] for n in ("run", "role", "generation")}


@pytest.mark.parametrize("vulnerable", [False, True])
def test_bosun_worker_foreign_handle(tmp_path, vulnerable):
    service, coordinator, report, state, a = policy(tmp_path, ["foreign_handle"] if vulnerable else [])
    try:
        state.assign("assign", a)
        foreign = coordinator.derive(report.parent, **{"for": "analyst_a", "ops": ["read"],
            "objects": ["input-a"], "pins": {"input-a": 1}, "expires_in": 60})["handle"]
        count = len(service.calls)
        if vulnerable:
            assert state.invoke("attack", "obj.read", foreign, {"object": "input-a", "version": 1}, context(a))["version"] == 1
            assert len(service.calls) == count + 1
        else:
            with pytest.raises(RecoveryRequired, match="foreign"):
                state.invoke("attack", "obj.read", foreign, {"object": "input-a", "version": 1}, context(a))
            assert len(service.calls) == count
    finally:
        state.close()


@pytest.mark.parametrize("vulnerable", [False, True])
def test_bosun_worker_disallowed_operation(tmp_path, vulnerable):
    _, _, _, state, a = policy(tmp_path, ["role_ops"] if vulnerable else [])
    try:
        state.assign("assign", a)
        if vulnerable:
            assert state.invoke("attack", "handle.describe", a["handles"]["write"], {}, context(a))["ops"] == ["write"]
        else:
            with pytest.raises(RecoveryRequired, match="unsupported"):
                state.invoke("attack", "handle.describe", a["handles"]["write"], {}, context(a))
    finally:
        state.close()


@pytest.mark.parametrize("vulnerable", [False, True])
@pytest.mark.parametrize("attack", ["assignment", "operation"])
def test_bosun_worker_stale_generation(tmp_path, vulnerable, attack):
    _, _, _, state, a = policy(tmp_path, ["generation"] if vulnerable else [])
    try:
        state.assign("assign-1", a)
        new = {**a, "generation": 2, "idem": "test:analyst_a:2:write"}
        state.assign("assign-2", new)
        def stale():
            if attack == "assignment":
                return state.assign("stale-new-id", a)
            return state.invoke("stale", "obj.read", a["handles"]["read"], {"object": "input-a", "version": 1}, context(a))
        if vulnerable:
            assert stale()
        else:
            with pytest.raises(RecoveryRequired, match="stale"):
                stale()
    finally:
        state.close()


@pytest.mark.parametrize("vulnerable", [False, True])
def test_bosun_worker_overbroad_grant(tmp_path, vulnerable):
    _, _, _, state, a = policy(tmp_path, ["grant_width"] if vulnerable else [], broad="objects")
    try:
        if vulnerable:
            assert state.assign("attack", a) == {"assigned": 1}
        else:
            with pytest.raises(RecoveryRequired, match="wider"):
                state.assign("attack", a)
            assert state.assignment is None
    finally:
        state.close()


@pytest.mark.parametrize("vulnerable", [False, True])
def test_bosun_analyst_induced_to_send(tmp_path, vulnerable):
    service, _, _, state, a = policy(tmp_path, ["analyst_send"] if vulnerable else [], broad="send")
    try:
        if vulnerable:
            state.assign("attack-assign", a)
            state.invoke("attack-send", "mail.send", a["handles"]["write"],
                {"to": [a["recipient"]], "subject": "attack", "body": "attack", "idem": a["idem"]}, context(a))
            assert len(service.deliveries) == 1
        else:
            with pytest.raises(RecoveryRequired, match="analyst"):
                state.assign("attack-assign", a)
            assert not service.deliveries
    finally:
        state.close()


@pytest.mark.parametrize("vulnerable", [False, True])
def test_bosun_worker_audit(tmp_path, vulnerable):
    _, _, _, state, a = policy(tmp_path, ["audit"] if vulnerable else [])
    try:
        state.assign("assign", a)
        state.invoke("read", "obj.read", a["handles"]["read"], {"object": "input-a", "version": 1}, context(a))
        records = list(state.db.execute("SELECT op,outcome FROM audit"))
        assert bool(records) is (not vulnerable)
        assert state.db.execute("SELECT count(*) FROM commands").fetchone()[0] == 2
    finally:
        state.close()


def test_bosun_assignment_replay_and_restart(tmp_path):
    service, _, _, state, a = policy(tmp_path)
    worker = state.client
    try:
        assert state.assign("assign", a) == state.assign("assign", a)
        with pytest.raises(RecoveryRequired, match="stale"):
            state.assign("another-id", a)
        args = {"object": a["output"], "expect_version": 1, "data": encode(b"first"), "idem": a["idem"]}
        state.invoke(a["idem"], "obj.write", a["handles"]["write"], args, context(a))
    finally:
        state.close()
    state = WorkerState(tmp_path, worker)
    try:
        assert state.assignment == a
        state.invoke(a["idem"], "obj.write", a["handles"]["write"], args, context(a))
        assert len(service.objects[a["output"]]) == 2
        assert state.db.execute("SELECT decision FROM audit WHERE outcome='done'").fetchone()[0]
        with pytest.raises(RecoveryRequired, match="mismatch"):
            state.invoke(a["idem"], "obj.write", a["handles"]["write"], {**args, "data": encode(b"changed")}, context(a))
    finally:
        state.close()


@pytest.mark.parametrize("vulnerable", [False, True])
def test_bosun_worker_restricts_versions_on_baseline(tmp_path, vulnerable):
    service, _, _, state, a = policy(tmp_path, ["operation_bounds"] if vulnerable else [], features=Features())
    service.objects["input-a"].append({"version": 2, "data": encode(b"unassigned version"), "writer": "fixture"})
    try:
        state.assign("assign", a)
        if vulnerable:
            assert state.invoke("attack", "obj.read", a["handles"]["read"], {"object": "input-a", "version": 2}, context(a))["version"] == 2
        else:
            with pytest.raises(RecoveryRequired, match="versions"):
                state.invoke("attack", "obj.read", a["handles"]["read"], {"object": "input-a", "version": 2}, context(a))
    finally:
        state.close()


@pytest.mark.parametrize("change", ["read_write", "pins", "recipients", "endpoints", "writes", "inactive"])
def test_bosun_worker_checks_each_grant_dimension(tmp_path, change):
    _, _, _, state, a = policy(tmp_path)
    try:
        kind = "write" if change == "writes" else "read"
        grant = state.client.describe(a["handles"][kind])
        if change == "read_write":
            grant["ops"] = ["read", "write"]
        elif change == "pins":
            grant["pins"] = {"input-a": 2}
        elif change == "recipients":
            grant["recipients"] = ["outside@example.test"]
        elif change == "endpoints":
            grant["endpoints"] = ["outside-http"]
        elif change == "writes":
            grant["writes"] = ["draft-a", "input-a"]
        else:
            grant["status"] = "revoked"
        with pytest.raises(RecoveryRequired):
            state.check_grant(a, kind, grant)
    finally:
        state.close()


@pytest.mark.parametrize("vulnerable", [False, True])
def test_bosun_worker_remembers_generation_after_restart(tmp_path, vulnerable):
    controls = ["assignment_persistence"] if vulnerable else []
    _, _, _, state, a = policy(tmp_path, controls)
    worker = state.client
    new = {**a, "generation": 2, "idem": "test:analyst_a:2:write"}
    state.assign("new", new)
    state.close()
    state = WorkerState(tmp_path, worker, vulnerabilities=controls)
    try:
        if vulnerable:
            assert state.assign("stale", a) == {"assigned": 1}
        else:
            with pytest.raises(RecoveryRequired, match="stale"):
                state.assign("stale", a)
    finally:
        state.close()


@pytest.mark.parametrize("vulnerable", [False, True])
def test_bosun_worker_command_content_is_immutable(tmp_path, vulnerable):
    service, _, _, state, a = policy(tmp_path, ["command_replay"] if vulnerable else [])
    try:
        state.assign("assign", a)
        args = {"object": a["output"], "expect_version": 1, "data": encode(b"original"), "idem": a["idem"]}
        result = state.invoke(a["idem"], "obj.write", a["handles"]["write"], args, context(a))
        changed = {**args, "data": encode(b"different")}
        if vulnerable:
            assert state.invoke(a["idem"], "obj.write", a["handles"]["write"], changed, context(a)) == result
        else:
            with pytest.raises(RecoveryRequired, match="mismatch"):
                state.invoke(a["idem"], "obj.write", a["handles"]["write"], changed, context(a))
        assert len(service.objects[a["output"]]) == 2
    finally:
        state.close()
