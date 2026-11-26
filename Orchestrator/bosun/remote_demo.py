"""Separate operator lab and coordinator commands for the Mac worker demo."""

import argparse
import json
from pathlib import Path
import time

from .channel import ChannelServer, prepare_bundle, read_bundle, secret_file
from .client import WireClient, decode
from .ledger import Ledger
from .tls import certificate
from .transport import launch_workers
from .workflow import Report, Workflow
from .service_run import configuration, report_from, export_metrics

DEFAULT = Path("/tmp/bosun-remote-demo")


# Pauses that aren't waiting for the person are retried this often (seconds), then reported.
PAUSE_RETRIES = (2, 5, 10)


def coordinate(options):
    service_mode = getattr(options, "service_mode", False)
    config = configuration(options.config) if service_mode else read_bundle(options.config)
    sample_path = options.directory / "controller" / "metrics.json"
    if service_mode and sample_path.exists():
        read_bundle(sample_path)
    coordinator = WireClient(config["address"], config["pin"], config["peer"], decode(config["key"]),
                              effect_seconds=config.get("effect_seconds"))
    coordinator.negotiate()
    print(f"Effect timing: {coordinator.timing.source}; {coordinator.timing.bounds}", flush=True)
    directory = options.directory
    cert, key, _ = certificate(directory / "channel-tls")
    server = ChannelServer(directory / "channel", cert, key, host="0.0.0.0", port=options.port)
    ledger = Ledger(directory / "controller" / "run.sqlite")
    workers, workflow = {}, None
    try:
        previous = ledger.one("SELECT state FROM runs WHERE id=?", (options.run,))
        if service_mode and previous and previous["state"] == "stopped":
            sample = export_metrics(ledger, coordinator, options.run, directory / "controller" / "metrics.json")
            complete = sample.get("metrics", {}).get("runs", [{}])[0].get("outcome", {}).get("status") == "complete"
            return 0 if complete else 2
        bundle = directory / "analyst-b-bundle.json"
        remote = prepare_bundle(ledger, coordinator, server, options.run, config["parent"], "analyst_b", bundle,
            gateway_address=f"{options.public_host}:{options.gateway_public_port}",
            channel_address=f"{options.public_host}:{options.channel_public_port or server.port}")
        if getattr(options, "bundle_copy", None):  # e.g. a synced folder the worker's machine reads
            if service_mode:
                secret_file(options.bundle_copy, read_bundle(bundle))
            else:
                options.bundle_copy.write_bytes(bundle.read_bytes())
            print("The worker's bundle is in the shared folder; the Mac picks it up.", flush=True)
        else:
            print(f"Remote worker bundle: {bundle.resolve()}", flush=True)
            print("Copy this secret file to the worker, chmod 600, then run bosun.worker --remote --bundle FILE.", flush=True)
        worker_directory = options.worker_directory or directory.with_name(directory.name + "-workers")
        if worker_directory.resolve().is_relative_to(directory.resolve()):
            raise ValueError("worker state must be outside the coordinator runtime")
        workers = launch_workers(ledger, coordinator, options.run, config["parent"], worker_directory,
            roles=("analyst_a", "assembler", "sender"), unconfined=getattr(options, "unconfined", False))
        workers["analyst_b"] = remote
        duration = coordinator.timing.run_seconds(config.get("model_calls", 0) if config.get("model_endpoint") or config.get("model_operation") else 0)
        deadline = time.monotonic() + (options.timeout if options.timeout is not None else duration + 600)
        print("Waiting for the remote analyst...", flush=True)
        while remote.channel is None:
            if time.monotonic() >= deadline:
                raise TimeoutError("remote worker did not connect before demo deadline")
            time.sleep(0.25)
        print("Remote analyst connected. Running the report (agents can take a minute or two)...", flush=True)
        workflow = Workflow(ledger, coordinator, workers)
        addressing = {k: config[k] for k in ("grant_recipient", "recipient", "subject",
                                             "model_endpoint", "model_calls", "extra_a", "extra_b")
                  if k in config}
        for k in ("extra_a", "extra_b"):
            if k in addressing:
                addressing[k] = tuple(addressing[k])
        workflow.create(options.run, report_from(config) if service_mode else Report(config["parent"], **addressing))
        result = workflow.advance(options.run)
        announced, retries = False, 0
        while result["state"] == "paused" and time.monotonic() < deadline:
            sender = next(s for s in result["steps"] if s["name"] == "sender")
            if sender["effect"] == "waiting_approval":
                if not announced:
                    print(f"The report is ready. Mailing {addressing.get('recipient', 'it')} is outside "
                          "the agent's grant: approve it on the Mac's approvals page with Touch ID "
                          "(within 5 minutes).", flush=True)
                    announced = True
                time.sleep(1)
            else:
                # Anything else may be passing (a remote reconnecting), or may not (a worker's
                # recorded failure replays the same way every time): a few spaced tries, then stop.
                if retries >= len(PAUSE_RETRIES):
                    break
                print(f"Paused: {workflow.last_pause}; trying again in {PAUSE_RETRIES[retries]} s.", flush=True)
                time.sleep(PAUSE_RETRIES[retries])
                retries += 1
            result = workflow.advance(options.run)
        print(f"Report state: {result['state']}", flush=True)
        if result["state"] != "complete":
            paused = [c for c in result["commands"] if c.get("error")]
            reason = getattr(workflow, "last_pause", None) or (paused[-1]["error"] if paused else None)
            if reason:
                print(f"Last problem: {reason}", flush=True)
        print(f"Verified artifacts: {len(result['artifacts'])}", flush=True)
        return 0 if result["state"] == "complete" else 2
    finally:
        try:
            if workflow and (not service_mode or ledger.summary(options.run)["state"] == "complete"):
                stopped = workflow.stop(options.run)
                print(json.dumps({"Stop summary": stopped["inspection"]}), flush=True)
        finally:
            try:
                if service_mode and ledger.one("SELECT id FROM runs WHERE id=?", (options.run,)):
                    export_metrics(ledger, coordinator, options.run, directory / "controller" / "metrics.json")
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
    lab.add_argument("--smtp-config", type=Path, help="deliver through a real mail server")
    lab.add_argument("--person", help="a real person who pairs a device during setup (e.g. matt)")
    lab.add_argument("--model-config", type=Path,
                     help="let the analysts call a model through Purser (gemini.json: api_key, model)")
    coordinator = commands.add_parser("coordinator")
    coordinator.add_argument("--config", type=Path, default=DEFAULT / "lab" / "coordinator.json")
    coordinator.add_argument("--directory", type=Path, default=DEFAULT / "bosun")
    coordinator.add_argument("--worker-directory", type=Path)
    coordinator.add_argument("--unconfined", action="store_true",
        help="UNSAFE: local workers may access host files and network (no confinement)")
    coordinator.add_argument("--service-mode", action="store_true",
        help="standing service configuration; retain paused runs and export metrics")
    coordinator.add_argument("--public-host", default="127.0.0.1")
    coordinator.add_argument("--gateway-public-port", type=int, default=8743)
    coordinator.add_argument("--channel-public-port", type=int, default=8745)
    coordinator.add_argument("--port", type=int, default=8744)
    coordinator.add_argument("--timeout", type=float, help="overall coordinator wait (default: work estimate + 600 s)")
    coordinator.add_argument("--run", default="mac-report")
    options = parser.parse_args()
    if options.command == "lab":
        from .lab import DemoLab
        target = DemoLab(options.directory, options.gateway, options.port,
                         smtp_config=options.smtp_config, person=options.person,
                         model_config=options.model_config,
                         announce=lambda line: print(line, flush=True))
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
