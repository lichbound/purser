"""Run, inspect, stop, and resume the explicitly simulated report slice."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from .client import Features, PurserError, canonical
from .demo import export, restore, setup
from .ledger import Ledger
from .recovery import RecoveryRequired
from .workflow import STEPS, Workflow

DEFAULT_DIRECTORY = Path(__file__).resolve().parents[1] / ".runtime" / "demo"


def _save(path, state):
    temporary = path.with_suffix(".tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
        stream.write(canonical(state) + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=DEFAULT_DIRECTORY)
    subs = parser.add_subparsers(dest="operation", required=True)
    run = subs.add_parser("run")
    run.add_argument("--demo", action="store_true", required=True,
                     help="use the local test service; sends no real mail")
    run.add_argument("--upcoming", action="store_true", help="simulate forthcoming Purser fields")
    run.add_argument("--id", default="report-demo")
    for name in ("status", "stop", "resume"):
        command = subs.add_parser(name)
        command.add_argument("run")
    args = parser.parse_args(argv)
    args.directory.mkdir(parents=True, exist_ok=True)
    path, snapshot = args.directory / "bosun.sqlite", args.directory / "fake-service.json"
    if args.operation == "status":
        if not path.exists():
            parser.error("no ledger in this directory")
        ledger = Ledger(path, read_only=True)
        try:
            print(json.dumps(ledger.summary(args.run), indent=2))
        finally:
            ledger.close()
        return 0
    if snapshot.exists():
        service = restore(json.loads(snapshot.read_text(encoding="utf-8")))
        coordinator = service.client("coordinator")
        workers = {role: service.client(role) for role in STEPS}
        report = None
    elif args.operation == "run" and not path.exists():
        service, coordinator, workers, report, _ = setup(
            Features(args.upcoming, args.upcoming, args.upcoming))
        _save(snapshot, export(service))
    else:
        parser.error("demo service state is missing; cannot infer or reset its authority")
    ledger = Ledger(path)
    workflow = Workflow(ledger, coordinator, workers)
    try:
        if args.operation == "run":
            if report is None:
                row = ledger.one("SELECT id FROM runs")
                if not row or row["id"] != args.id:
                    parser.error("existing demo belongs to another run")
            else:
                workflow.create(args.id, report)
            result = workflow.advance(args.id)
        elif args.operation == "resume":
            result = workflow.advance(args.run)
        else:
            result = workflow.stop(args.run)
        print(json.dumps({"backend": "simulated; no real mail", "timing": workflow.timing.describe(), **result}, indent=2))
        return 0 if result["state"] in {"complete", "stopped"} else 2
    except (PurserError, RecoveryRequired, ValueError) as exc:
        print(json.dumps({"error": str(exc)}))
        return 2
    finally:
        _save(snapshot, export(service))
        ledger.close()


if __name__ == "__main__":
    raise SystemExit(main())
