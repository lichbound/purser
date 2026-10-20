"""Run with an archived Bosun on PYTHONPATH, never today's schema constructors.

Explicit simulator fixtures, not gateway evidence. Every identity is synthetic.
The same bridge is used to resume saved worker receipts with today's code.
"""

import json
import os
from pathlib import Path
import sys

from bosun.assignments import WorkerState
from bosun.client import Features, encode
from bosun.demo import setup, export
from bosun.ledger import Ledger
from bosun.transport import WorkerProxy
from bosun import worker
from bosun.workflow import STEPS, Workflow


class SavedWorker(WorkerProxy):
    def __init__(self, directory, client):
        super().__init__(None, None, client.peer)
        directory.mkdir(parents=True, exist_ok=True)
        self.state = WorkerState(directory, client)

    def send(self, request):
        self.reply = worker.respond(self.state, json.loads(json.dumps(request)))

    def receive(self):
        return self.reply

    def close(self):
        self.state.close()


def generate(directory, era):
    from bosun.channel import secret_file, channel_identity, ChannelServer
    from bosun.tls import certificate
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption
    directory.mkdir(parents=True)
    for outcome in ("complete", "held"):
        target = directory / outcome
        target.mkdir()
        features = Features.from_names(["object_views", "write_idem", "requester_pools", "command_idem",
            "send_decision", "status_by_idem", "approval_status", "read_attribution", "invite_reissue"])
        service, coordinator, clients, report, _ = setup(features)
        workers = {}
        for role in STEPS:
            state_dir = target / "workers" / role
            config = {"address": "fixture.invalid:1", "pin": "0" * 64, "peer": role, "code": None}
            # The archived identity() generates/saves its key and pending state.
            # Its transport is replaced by the explicit simulator, not enrollment.
            original = worker.WireClient
            def simulated(address, pin, peer, raw, **kwargs):
                client = clients[peer]
                client.key = Ed25519PrivateKey.from_private_bytes(raw)
                return client
            worker.WireClient = simulated
            try:
                client, lock = worker.identity(state_dir, config)
            finally:
                worker.WireClient = original
            os.close(lock)
            channel_identity(state_dir, client)
            workers[role] = SavedWorker(state_dir, client)
        ledger = Ledger(target / "run.sqlite")
        engine = Workflow(ledger, coordinator, workers)
        run = f"saved{era}-{outcome}"
        service.uncertain_next = outcome == "held"
        try:
            if era == "8":
                from bosun.schedule import tick
                from bosun.service_run import export_metrics
                raw = Ed25519PrivateKey.generate().private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
                secret_file(target / "coordinator.json", {"address": "fixture.invalid:1", "pin": "0" * 64,
                    "peer": "coordinator", "key": encode(raw), "parent": report.parent})
                def advance(config, location, scheduled_run):
                    nonlocal run
                    run = scheduled_run
                    engine.create(run, report)
                    result = engine.advance(run)
                    export_metrics(ledger, coordinator, run, location / "controller" / "metrics.json")
                    return result
                got = tick(target / "coordinator.json", target / "scheduled", "saved8", runner=advance)
            else:
                engine.create(run, report)
                got = engine.advance(run)
            assert got["state"] == ("paused" if outcome == "held" else "complete"), got
            manifest = {"run": run, "outcome": outcome, "era": era}
            secret_file(target / "manifest.json", manifest)
            secret_file(target / "fake-service.json", export(service))
            # Also preserve the remote channel registry, including a used token.
            cert, key, _ = certificate(target / "tls")
            server = ChannelServer(target / "channel", cert, key, port=0)
            try:
                server.prepare("saved_remote")
                server.db.execute("UPDATE workers SET used=1,public='synthetic-public'")
            finally:
                server.close()
        finally:
            for client in workers.values():
                client.close()
            ledger.close()
        # TLS here served only the temporary fixture generator; no reader needs it.
        import shutil
        shutil.rmtree(target / "tls")
        for path in target.rglob("*"):
            if path.is_file() and (path.name.endswith(".lock") or path.name == "lock"):
                path.unlink()


if __name__ == "__main__":
    generate(Path(sys.argv[1]), sys.argv[2])
