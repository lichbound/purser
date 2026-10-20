"""Coordinator execution against an enrolled service. No operator tooling here."""

from dataclasses import fields
from pathlib import Path

from .channel import read_bundle, secret_file
from .client import WireClient, decode
from .ledger import Ledger
from .metrics import metrics
from .transport import launch_workers
from .workflow import Report, Workflow


def configuration(path):
    config = read_bundle(Path(path))
    config.pop("schema", None)  # Format metadata never changes a legacy schedule fingerprint.
    # No operator state/socket or credential configuration enters this process.
    allowed = {"address", "pin", "peer", "key", "parent", "effect_seconds"} | {f.name for f in fields(Report)}
    if set(config) - allowed:
        raise ValueError("coordinator configuration contains non-client fields")
    return config


def connect(config):
    return WireClient(config["address"], config["pin"], config["peer"], decode(config["key"]),
                      effect_seconds=config.get("effect_seconds"))


def report_from(config):
    values = {f.name: config[f.name] for f in fields(Report) if f.name in config}
    for key in ("extra_a", "extra_b"):
        if key in values:
            values[key] = tuple(values[key])
    return Report(**values)


def export_metrics(ledger, coordinator, run, path):
    """Always publish an envelope, including an explicit unavailable observation."""
    import time
    if Path(path).exists():
        read_bundle(Path(path))  # Refuse a future export before overwriting it.
    try:
        payload = {"available": True, "metrics": metrics(ledger, coordinator, run)}
    except Exception as exc:
        payload = {"available": False, "error": type(exc).__name__,
                   "reason": "gateway evidence unavailable; run state retained"}
    secret_file(Path(path), {"schema": 1, "run": run, "observed_at": time.time(), **payload})
    return payload


def execute(config_path, directory, run, *, checkpoint=None):
    """One four-local-worker advancement; pauses and crashes retain authority/IDs."""
    config = configuration(config_path)
    directory = Path(directory)
    sample_path = directory / "controller" / "metrics.json"
    if sample_path.exists():
        read_bundle(sample_path)
    client = connect(config)
    ledger = Ledger(directory / "controller" / "run.sqlite")
    workers = {}
    try:
        client.negotiate()
        old = ledger.one("SELECT state FROM runs WHERE id=?", (run,))
        # A committed completion needs only fresh evidence, never worker issuance.
        if old and old["state"] == "stopped":
            return ledger.summary(run)
        workers = launch_workers(ledger, client, run, config["parent"], directory / "workers")
        workflow = Workflow(ledger, client, workers, checkpoint=checkpoint)
        workflow.create(run, report_from(config))
        result = workflow.advance(run)
        if result["state"] == "complete":
            # Fence old workers before another report may reuse these outputs.
            workflow.stop(run)
        return result
    finally:
        try:
            if ledger.one("SELECT id FROM runs WHERE id=?", (run,)):
                export_metrics(ledger, client, run, directory / "controller" / "metrics.json")
        finally:
            for worker in workers.values():
                worker.close()
            ledger.close()
            client.close()


def execute_remote(config_path, directory, run, *, host, share, person="matt",
                   gateway_port=8753, channel_port=8745, listen_port=8744, timeout=None):
    """Scheduled Mac variant: pairing must already exist; no operator operations."""
    import argparse
    import time
    from .client import pinned_socket
    from .remote_demo import coordinate
    config = configuration(config_path)
    address = f"{host}:{gateway_port}"
    sock = pinned_socket(address, config["pin"])
    sock.close()
    share = Path(share)
    share.mkdir(parents=True, exist_ok=True, mode=0o700)
    secret_file(share / "pairing.json", {"mode": "existing", "gateway": address,
        "fingerprint": config["pin"], "person": person, "run": run, "created": time.time()})
    try:
        code = coordinate(argparse.Namespace(config=Path(config_path), directory=Path(directory),
            worker_directory=None, public_host=host, gateway_public_port=gateway_port,
            channel_public_port=channel_port, port=listen_port, timeout=timeout, run=run,
            bundle_copy=share / "bundle.json", unconfined=False, service_mode=True))
        return {"state": "complete" if code == 0 else "paused"}
    finally:
        for name in ("pairing.json", "bundle.json"):
            (share / name).unlink(missing_ok=True)
