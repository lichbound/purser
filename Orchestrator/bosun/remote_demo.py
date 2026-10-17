"""Separate operator lab and coordinator commands for the Mac worker demo."""

import argparse
import json
from pathlib import Path
import time

from .channel import ChannelServer, prepare_bundle, read_bundle
from .client import WireClient, decode
from .ledger import Ledger
from .tls import certificate
from .transport import launch_workers
from .workflow import Report, Workflow

DEFAULT = Path("/tmp/bosun-remote-demo")


def coordinate(options):
    config = read_bundle(options.config)
    coordinator = WireClient(config["address"], config["pin"], config["peer"], decode(config["key"]))
    directory = options.directory
    cert, key, _ = certificate(directory / "channel-tls")
    server = ChannelServer(directory / "channel", cert, key, host="0.0.0.0", port=options.port)
    ledger = Ledger(directory / "controller" / "run.sqlite")
    workers, workflow = {}, None
    try:
        bundle = directory / "analyst-b-bundle.json"
        remote = prepare_bundle(ledger, coordinator, server, options.run, config["parent"], "analyst_b", bundle,
            gateway_address=f"{options.public_host}:{options.gateway_public_port}",
            channel_address=f"{options.public_host}:{options.channel_public_port or server.port}")
        print(f"Remote worker bundle: {bundle.resolve()}", flush=True)
        print("Copy this secret file to the worker, chmod 600, then run bosun.worker --remote --bundle FILE.", flush=True)
        worker_directory = options.worker_directory or directory.with_name(directory.name + "-workers")
        if worker_directory.resolve().is_relative_to(directory.resolve()):
            raise ValueError("worker state must be outside the coordinator runtime")
        workers = launch_workers(ledger, coordinator, options.run, config["parent"], worker_directory,
            roles=("analyst_a", "assembler", "sender"))
        workers["analyst_b"] = remote
        deadline = time.monotonic() + options.timeout
        print("Waiting for the remote analyst...", flush=True)
        while remote.channel is None:
            if time.monotonic() >= deadline:
                raise TimeoutError("remote worker did not connect before demo deadline")
            time.sleep(0.25)
        workflow = Workflow(ledger, coordinator, workers)
        workflow.create(options.run, Report(config["parent"]))
        result = workflow.advance(options.run)
        while result["state"] == "paused" and time.monotonic() < deadline:
            time.sleep(0.25)
            result = workflow.advance(options.run)
        print(f"Report state: {result['state']}", flush=True)
        print(f"Verified artifacts: {len(result['artifacts'])}", flush=True)
        return 0 if result["state"] == "complete" else 2
    finally:
        try:
            if workflow:
                workflow.stop(options.run)
        finally:
            for worker in workers.values():
                worker.close()
            ledger.close()
            server.close()
            coordinator.close()


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    lab = commands.add_parser("lab")
    lab.add_argument("--directory", type=Path, default=DEFAULT / "lab")
    lab.add_argument("--gateway", type=Path, default=Path(__file__).resolve().parents[2] / "gateway")
    lab.add_argument("--port", type=int, default=8742)
    coordinator = commands.add_parser("coordinator")
    coordinator.add_argument("--config", type=Path, default=DEFAULT / "lab" / "coordinator.json")
    coordinator.add_argument("--directory", type=Path, default=DEFAULT / "bosun")
    coordinator.add_argument("--worker-directory", type=Path)
    coordinator.add_argument("--public-host", default="127.0.0.1")
    coordinator.add_argument("--gateway-public-port", type=int, default=8743)
    coordinator.add_argument("--channel-public-port", type=int, default=8745)
    coordinator.add_argument("--port", type=int, default=8744)
    coordinator.add_argument("--timeout", type=float, default=600)
    coordinator.add_argument("--run", default="mac-report")
    options = parser.parse_args()
    if options.command == "lab":
        from .lab import DemoLab
        target = DemoLab(options.directory, options.gateway, options.port)
        try:
            print(f"Coordinator configuration: {target.config_path.resolve()}", flush=True)
            print("Lab ready; effects go to the independent local receiver. Ctrl-C stops it.", flush=True)
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass
        finally:
            target.close()
        return 0
    return coordinate(options)


if __name__ == "__main__":
    raise SystemExit(main())
