"""One outbound network worker and three pipe workers, all actual processes."""

import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import time
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

import pytest

from bosun.channel import ChannelServer, prepare_bundle, read_bundle
from bosun.client import ReplyLost, decode, encode, receive
from bosun.ledger import Ledger
from bosun.recovery import RecoveryRequired
from bosun.tls import certificate
from bosun.transport import launch_workers
from bosun.workflow import Report, Workflow
from test_bosun_real_gateway import real_gateway, reachable_material


@pytest.mark.parametrize("real_gateway", ["all_features"], indirect=True)
@pytest.mark.parametrize("disconnect", [False, True])
def test_bosun_network_report_and_worker_boundary(tmp_path, real_gateway, disconnect):
    lab = real_gateway
    coordinator = lab["clients"]["coordinator"]
    cert, key, _ = certificate(tmp_path / "channel-tls")
    server = ChannelServer(tmp_path / "controller" / "channel", cert, key, port=0)
    ledger = Ledger(tmp_path / "controller" / "run.sqlite")
    worker_process = None
    try:
        bundle_path = tmp_path / "bundle.json"
        remote = prepare_bundle(ledger, coordinator, server, "remote-test", lab["parent"], "analyst_b", bundle_path,
            gateway_address=coordinator.address, channel_address=f"127.0.0.1:{server.port}")
        assert bundle_path.stat().st_mode & 0o777 == 0o600
        state = tmp_path / "remote-worker"
        worker_process = subprocess.Popen([sys.executable, "-m", "bosun.worker", "--remote", "--bundle", str(bundle_path),
            "--state", str(state)], cwd=Path(__file__).resolve().parents[1],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        local = launch_workers(ledger, coordinator, "remote-test", lab["parent"], tmp_path / "local-workers",
                               roles=("analyst_a", "assembler", "sender"))
        lab["workers"].update(local)
        workers = {**local, "analyst_b": remote}
        workflow = Workflow(ledger, coordinator, workers)
        workflow.create("remote-test", Report(lab["parent"]))
        if disconnect:
            original = remote.receive
            command, control = lab["command"], lab["control"]
            fired = False

            def cut_after_request():
                nonlocal fired
                if not fired and remote.command is None and remote.assignment and remote.serial:
                    # Only cut the compute reply; assign/hello must complete first.
                    if getattr(remote, "last_op", None) == "compute":
                        fired = True
                        remote.active.close()
                        raise ReplyLost("test cuts channel during computation")
                return original()

            send = remote.send

            def record(request):
                remote.last_op = request["op"]
                if request["op"] == "compute" and not fired:
                    command("pause.arm", point="write.admitted")
                send(request)
                if request["op"] == "compute" and not fired:
                    # The worker is actually inside publication, with the real
                    # gateway holding it before commit. Cut the channel there.
                    event = receive(control)
                    assert event["event"] == "paused" and event["peer"] == remote.peer
                    remote.active.close()
                    command("resume")

            remote.send, remote.receive = record, cut_after_request
        result = workflow.advance("remote-test")
        deadline = time.monotonic() + 20
        while result["state"] == "paused" and time.monotonic() < deadline:
            time.sleep(0.1)
            result = workflow.advance("remote-test")
        assert result["state"] == "complete"
        if disconnect:
            assert fired
        records = [json.loads(line) for line in lab["receiver_log"].read_text().splitlines()]
        assert len(records) == 1
        assert (lab["root"] / "store" / "objects" / "report" / "2.data").read_bytes() == b"# Analyst A\nFIRST INPUT\n# Analyst B\nSECOND INPUT"
        assert len(list((lab["root"] / "store" / "objects" / "draft-b").glob("*.data"))) == 2
        a = remote.assignment
        foreign = coordinator.derive(lab["parent"], **{"for": remote.peer, "ops": ["read"],
            "objects": ["input-b"], "pins": {"input-b": 1}, "expires_in": 60})["handle"]
        with pytest.raises(RecoveryRequired, match="foreign"):
            remote.read(foreign, "input-b", 1)
        broad = coordinator.derive(lab["parent"], **{"for": remote.peer, "ops": ["write"],
            "objects": ["draft-b", "input-b"], "writes": ["draft-b", "input-b"], "expires_in": 60})["handle"]
        with pytest.raises(RecoveryRequired, match="wider"):
            remote.assign(**{**a, "generation": 2, "idem": "remote-test:analyst_b:2:write",
                              "handles": {**a["handles"], "write": broad}})
        remote.bind(a)
        own = json.loads((state / "identity.json").read_text())
        channel_key = json.loads((state / "channel-key.json").read_text())["key"]
        assert own["key"] != channel_key
        material = reachable_material(workflow)
        person_raw = lab["person_key"].private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        assert person_raw not in material
        disk = b"".join(p.read_bytes() for p in (tmp_path / "controller").rglob("*") if p.is_file())
        for secret in (own["key"], channel_key):
            assert secret.encode() not in material + disk
            assert decode(secret) not in material + disk
        audit = sqlite3.connect(state / "work.sqlite")
        try:
            assert audit.execute("SELECT count(*) FROM audit WHERE op='obj.write' AND outcome='done'").fetchone()[0] == 1
            assert audit.execute("SELECT count(*) FROM audit WHERE outcome='denied'").fetchone()[0] >= 1
        finally:
            audit.close()
        assert workflow.stop("remote-test")["state"] == "stopped"
    finally:
        if worker_process:
            worker_process.terminate()
            _, error = worker_process.communicate(timeout=5)
            assert worker_process.returncode in {-15, 0}, error.decode()
        server.close()
        ledger.close()
