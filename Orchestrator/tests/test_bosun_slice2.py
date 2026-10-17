"""Recovery contracts and attacks added for the second slice."""

import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from bosun.client import Features, Operations, PurserError, ReplyLost, Unsupported, WireClient, encode
from bosun.demo import setup
from bosun.ledger import Ledger
from bosun.recovery import Commands, RecoveryRequired
from bosun.transport import launch_workers
from bosun.workflow import Workflow, deterministic_worker

ALL = Features.from_names(["object_views", "write_idem", "requester_pools", "send_decision",
    "status_by_idem", "command_idem", "invite_reissue", "approval_status", "read_attribution"])


@pytest.mark.parametrize("vulnerable", [False, True])
def test_bosun_unlisted_features_never_authorize_new_shapes(vulnerable):
    features = Features.from_names([], vulnerabilities=["assumed_features"] if vulnerable else [])
    assert features.object_views is vulnerable
    assert features.command_idem is vulnerable
    assert features.requester_budget is vulnerable
    assert features.approval_status is vulnerable


def test_bosun_features_come_only_from_hello():
    class Gateway(Operations):
        peer = "worker"
        features = ALL

        def call(self, op, handle, args):
            assert (op, handle, args) == ("hello", None, {})
            return {"peer": "worker", "protocol": 1, "features": ["requester_pools", "future-unknown"]}

    client = Gateway()
    assert client.negotiate() == Features(requester_budget=True)
    with pytest.raises(Unsupported):
        client.derive("h", **{"for": "worker", "ops": [], "expires_in": 1, "idem": "derive"})
    with pytest.raises(Unsupported):
        client.invite("h", name="new", ops=[], expires_in=1, idem="invite")
    with pytest.raises(Unsupported):
        client.invite_reissue("h", "invite")
    with pytest.raises(Unsupported):
        client.approval_request("h", "mail.send", {}, idem="approval")
    with pytest.raises(Unsupported):
        client.approval_status("h", "approval")
    with pytest.raises(Unsupported):
        client.status("h", idem="send")
    for args in ({}, {"decision": "d", "idem": "i"}):
        with pytest.raises(ValueError):
            client.status("h", **args)


@pytest.mark.parametrize("reply", [
    {"peer": "other", "protocol": 1}, {"peer": "worker", "protocol": 2},
    {"peer": "worker", "protocol": 1, "features": "object_views"}])
def test_bosun_invalid_hello_fails_closed(reply):
    class Gateway(Operations):
        peer = "worker"

        def call(self, *args):
            return reply

    with pytest.raises(ValueError):
        Gateway().negotiate()


@pytest.mark.parametrize("op", ["handle.derive", "obj.write", "approval.request"])
def test_bosun_new_commands_recover_after_lost_reply(lab, op):
    service, ledger, workflow, report, _ = lab(ALL)
    if op == "approval.request":
        from dataclasses import replace
        with ledger.transaction() as db:
            from dataclasses import asdict
            from bosun.client import canonical
            db.execute("UPDATE runs SET config=?", (canonical(asdict(replace(report, recipient="other@example.test"))),))
    service.lose_reply(op)
    assert workflow.advance("test")["state"] == "paused"
    before = len(service.approvals)
    result = workflow.advance("test")
    assert result["state"] == ("paused" if op == "approval.request" else "complete")
    assert len(service.approvals) == before
    for row in ledger.all("SELECT * FROM outbox"):
        if row["method"] in {"derive", "write", "approval_request"}:
            assert json.loads(row["request"])["args"]["idem"] == row["id"]
    assert all(len(service.objects[o]) <= 2 for o in ("draft-a", "draft-b", "report"))


def test_bosun_invite_replay_reissue_never_replaces_enrolled(tmp_path):
    service, coordinator, _, report, _ = setup(ALL)
    coordinator.negotiate()
    ledger = Ledger(tmp_path / "controller" / "ledger.sqlite")
    commands = Commands(ledger, {coordinator.peer: coordinator})
    args = {"name": "new-worker", "ops": [], "objects": [], "expires_in": 60}
    try:
        service.lose_reply("agent.invite")
        with pytest.raises(RecoveryRequired):
            commands.execute("invite-id", "run", coordinator.peer, "invite", report.parent, args)
        replay = commands.execute("invite-id", "run", coordinator.peer, "invite", report.parent, args)
        assert replay["code"] is None and len(service.invitations) == 1
        with pytest.raises(PurserError, match="replay_mismatch"):
            coordinator.invite(report.parent, **{**args, "expires_in": 61, "idem": "invite-id"})
        first = coordinator.invite_reissue(report.parent, replay["invite"])
        second = coordinator.invite_reissue(report.parent, replay["invite"])
        with pytest.raises(PurserError, match="unknown_invite"):
            service.redeem(first["code"])
        worker, _ = service.redeem(second["code"])
        assert worker.peer == "new-worker"
        with pytest.raises(PurserError, match="invite_closed"):
            coordinator.invite_reissue(report.parent, replay["invite"])
    finally:
        ledger.close()


def test_bosun_status_idem_recovers_after_lost_send_and_revocation(lab):
    service, ledger, workflow, _, _ = lab(ALL)
    service.lose_reply("mail.send")
    assert workflow.advance("test")["state"] == "paused"
    root = ledger.one("SELECT handle FROM runs")["handle"]
    service.grants[root]["revoked"] = True
    assert workflow.advance("test")["state"] == "complete"
    assert len(service.deliveries) == 1
    assert len([c for c in service.calls if c["op"] == "mail.send"]) == 1
    assert any(c["op"] == "status.get" and "idem" in c["args"] for c in service.calls)


@pytest.mark.parametrize("uncertain", [False, True])
def test_bosun_used_approval_does_not_block_outcome_recovery(lab, uncertain):
    from dataclasses import asdict, replace
    from bosun.client import canonical
    service, ledger, workflow, report, person = lab(ALL)
    with ledger.transaction() as db:
        db.execute("UPDATE runs SET config=?", (canonical(asdict(replace(report, recipient="other@example.test"))),))
    workflow.advance("test")
    aid = ledger.one("SELECT approval FROM steps WHERE name='sender'")["approval"]
    service.approve(aid, person)
    service.uncertain_next = uncertain
    if not uncertain:
        service.lose_reply("mail.send")
    assert workflow.advance("test")["state"] == "paused"
    if uncertain:
        assert workflow.advance("test")["state"] == "paused"
        service.settle(service.deliveries[0]["decision"])
    assert workflow.advance("test")["state"] == "complete"
    assert len(service.deliveries) == 1
    assert len([c for c in service.calls if c["op"] == "mail.send"]) == 1


def test_bosun_stop_recovers_the_same_ambiguous_run_grant(lab):
    service, ledger, workflow, _, _ = lab(ALL)
    service.lose_reply("handle.derive")
    assert workflow.advance("test")["state"] == "paused"
    granted = set(service.grants)
    assert workflow.stop("test")["state"] == "stopped"
    assert set(service.grants) == granted
    recovered = json.loads(ledger.one("SELECT reply FROM outbox WHERE id='test:run:0:derive'")["reply"])["handle"]
    assert service.grants[recovered]["revoked"]


@pytest.mark.parametrize("vulnerable", [False, True])
def test_bosun_same_bytes_from_wrong_writer_are_rejected(lab, vulnerable):
    service = None

    def liar(job):
        artifact = deterministic_worker(job)
        service.objects[job.output][-1]["writer"] = "another-worker"
        return artifact

    service, ledger, workflow, _, _ = lab(ALL, worker=liar,
        vulnerabilities=["attribution"] if vulnerable else [])
    result = workflow.advance("test")
    assert (result["state"] == "complete") is vulnerable
    assert bool(ledger.all("SELECT * FROM artifacts")) is vulnerable
    assert bool(service.deliveries) is vulnerable


@pytest.mark.parametrize("vulnerable", [False, True])
def test_bosun_parent_refuses_private_worker_clients(tmp_path, vulnerable):
    service, coordinator, _, _, _ = setup()
    key = Ed25519PrivateKey.generate().private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    workers = {role: WireClient("127.0.0.1:1", "0" * 64, role, key)
               for role in ("analyst_a", "analyst_b", "assembler", "sender")}
    # No network is necessary: this test attacks retained object ownership.
    for worker in workers.values():
        worker.negotiate = lambda: Features()
    ledger = Ledger(tmp_path / "ledger.sqlite")
    try:
        if vulnerable:
            workflow = Workflow(ledger, coordinator, workers, vulnerabilities=["worker_keys"])
            assert workflow.workers["sender"].key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()) == key
        else:
            with pytest.raises(ValueError, match="private keys"):
                Workflow(ledger, coordinator, workers)
    finally:
        ledger.close()


@pytest.mark.parametrize("vulnerable", [False, True])
def test_bosun_pending_approval_is_polled_without_effect_attempt(lab, vulnerable):
    from dataclasses import asdict, replace
    from bosun.client import canonical
    service, ledger, workflow, report, _ = lab(ALL,
        vulnerabilities=["approval_poll"] if vulnerable else [])
    with ledger.transaction() as db:
        db.execute("UPDATE runs SET config=?", (canonical(asdict(replace(report, recipient="other@example.test"))),))
    assert workflow.advance("test")["state"] == "paused"
    assert workflow.advance("test")["state"] == "paused"
    assert any(c["op"] == "mail.send" for c in service.calls) is vulnerable
    assert any(c["op"] == "approval.status" for c in service.calls) is (not vulnerable)
    assert not service.deliveries


def test_bosun_worker_state_cannot_be_under_controller(tmp_path):
    _, coordinator, _, report, _ = setup(ALL)
    ledger = Ledger(tmp_path / "controller" / "ledger.sqlite")
    try:
        with pytest.raises(ValueError, match="outside"):
            launch_workers(ledger, coordinator, "run", report.parent, ledger.path.parent / "workers")
    finally:
        ledger.close()


@pytest.mark.parametrize("vulnerable", [False, True])
def test_bosun_delayed_pipe_reply_cannot_settle_another_command(vulnerable):
    import struct
    from bosun.client import canonical
    from bosun.transport import WorkerProxy

    class Pipe:
        closed = False
        body = canonical({"re": "previous-command", "result": {"status": "accepted"}}).encode()
        remaining = struct.pack(">I", len(body)) + body

        def settimeout(self, seconds):
            self.timeout = seconds

        def sendall(self, data):
            pass

        def recv(self, length):
            result, self.remaining = self.remaining[:length], self.remaining[length:]
            return result

        def close(self):
            self.closed = True

    pipe = Pipe()
    worker = WorkerProxy(None, pipe, "sender", vulnerabilities=["pipe_correlation"] if vulnerable else [])
    if vulnerable:
        assert worker.call("mail.send", "handle", {}) == {"status": "accepted"}
    else:
        with pytest.raises(ReplyLost):
            worker.call("mail.send", "handle", {})
        assert pipe.closed


def test_bosun_key_scan_detects_a_captured_private_key():
    from test_bosun_real_gateway import reachable_material
    key = Ed25519PrivateKey.generate()
    raw = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())

    class Holder:
        callback = None

    holder = Holder()
    holder.callback = lambda: key
    assert raw in reachable_material(holder)


@pytest.mark.parametrize("vulnerable", [False, True])
@pytest.mark.parametrize("hide_features", [False, True])
def test_bosun_worker_cannot_invent_a_delivery_receipt(lab, vulnerable, hide_features):
    service, ledger, workflow, _, _ = lab(ALL,
        vulnerabilities=["effect_receipt"] if vulnerable else [])
    sender = workflow.workers["sender"]
    if hide_features:
        # A worker cannot disable independent verification by hiding support.
        sender.features = Features()
    original = sender.call

    def lie(op, handle, args):
        if op == "mail.send":
            return {"status": "accepted", "decision": "invented-receipt"}
        if op == "status.get":
            raise AssertionError("outcomes must be observed through the coordinator's own session")
        return original(op, handle, args)

    sender.call = lie
    result = workflow.advance("test")
    assert (result["state"] == "complete") is vulnerable
    assert not service.deliveries
    if not vulnerable:
        assert any(c["op"] == "status.get" and c["peer"] == "coordinator" for c in service.calls)
