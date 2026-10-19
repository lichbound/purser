"""Operator shell for the two-machine service flow. Never starts a gateway."""

import argparse
import json
from pathlib import Path
import time

from .channel import secret_file
from .client import pinned_socket
from .remote_demo import coordinate
from .schedule import tick
from .service_run import configuration
from .service_setup import Admin, setup


def require_reachable(address, pin):
    try:
        sock = pinned_socket(address, pin)
        sock.close()
    except Exception as exc:
        raise RuntimeError(f"The Mac gateway address {address} is unreachable or its pin differs. "
                           "Start the printed Windows forwarder and check the LAN address; "
                           "the Mac half has not been started.") from exc


def run(options):
    from .easy import lan_ip, publish_kit, say
    host = options.public_host or lan_ip()
    say("Run these yourself in Windows PowerShell (keep both windows open):")
    say("powershell -ExecutionPolicy Bypass -File .\\Orchestrator\\forward.ps1 -ListenPort 8753 -TargetPort 8753")
    say("powershell -ExecutionPolicy Bypass -File .\\Orchestrator\\forward.ps1 -ListenPort 8745 -TargetPort 8744")
    directory = options.service_directory.expanduser().resolve()
    config_path = directory / "coordinator.json"
    operator = Admin(options.service)
    # This is operator setup, outside coordinate(), which only receives config_path.
    status = operator("status")
    address = f"{host}:{options.gateway_public_port}"
    require_reachable(address, status["certificate_sha256"])
    if not config_path.exists():
        recipient = options.recipient or input("Report recipient (your inbox): ").strip()
        setup(options.service, directory, person=options.person, recipient=recipient,
              input_a=options.input_a, input_b=options.input_b, model_endpoint=options.model_endpoint)
    config = configuration(config_path)
    if config["pin"] != status["certificate_sha256"]:
        raise ValueError("Bosun was enrolled with a different service certificate")
    share = options.share
    share.mkdir(parents=True, exist_ok=True)
    for stale in ("pairing.json", "bundle.json"):
        (share / stale).unlink(missing_ok=True)
    publish_kit(share)
    agents = operator("agents")
    paired = any(d["person"] == options.person and d["status"] == "active" for d in agents["devices"])
    pairing = {"mode": "existing"} if paired else operator("pair", "open", options.person)
    if not paired and (pairing.get("status") not in {"open", "ready"} or not pairing.get("code")
                       or pairing.get("certificate_sha256") != status["certificate_sha256"]):
        raise RuntimeError("Person pairing is waiting for recovery or clock certainty; no worker started")

    def remote_runner(path, target, run):
        secret_file(share / "pairing.json", {"gateway": address,
            "fingerprint": status["certificate_sha256"], "person": options.person, "run": run,
            "created": time.time(), **pairing})
        say("On the Mac: sh ~/Documents/Purser/kit/start.sh")
        result = coordinate(argparse.Namespace(config=path, directory=target, worker_directory=None,
            public_host=host, gateway_public_port=options.gateway_public_port,
            channel_public_port=options.channel_public_port, port=8744, timeout=None, run=run,
            bundle_copy=share / "bundle.json", unconfined=options.unconfined, service_mode=True))
        return {"state": "complete" if result == 0 else "paused"}

    try:
        result = tick(config_path, directory / "runs", "mac-report", runner=remote_runner)
        say(json.dumps(result))
        return 0 if result["state"] == "complete" else 2
    finally:
        for stale in ("pairing.json", "bundle.json"):
            (share / stale).unlink(missing_ok=True)
        # The service, its unit and certificate are always left running/intact.
