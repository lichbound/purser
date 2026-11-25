"""One timer invocation: resume unfinished work, otherwise start one named report.

The output reservation lives beside coordinator.json, shared by all schedule
names/directories using that identity. A completed run is released only after
its last metrics sample confirms complete lineage evidence and no held effects.
"""

import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import signal

from .channel import read_bundle, secret_file
from .client import canonical
from . import state_json
from .service_run import configuration, execute, execute_remote
from . import signed

VULNERABILITIES = frozenset({"overlapping_runs"})


@contextmanager
def exclusive(path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink():
        raise ValueError("schedule lock cannot be a symlink")
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def tick(config_path, directory, name, *, vulnerabilities=(), runner=execute, authority=signed.ensure_authority):
    if set(vulnerabilities) - VULNERABILITIES:
        raise ValueError("unknown schedule vulnerable control")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,24}", name):
        raise ValueError("invalid schedule name")
    config_path, directory = Path(config_path).resolve(), Path(directory).resolve()
    config = configuration(config_path)
    # All reports under this coordinator serialize, including differently named timers.
    state_path = config_path.parent / "schedule.json"
    with exclusive(config_path.parent / "schedule.lock"):
        state = read_bundle(state_path) if state_path.exists() else {"schema": 1, "next": 1, "active": None}
        active = state["active"]
        # A signed coordinator renews its root between runs (D34(4)); unapproved, nothing new starts.
        renewal = authority(config_path, active_run=bool(active))
        if renewal["state"] == "waiting" and not active:
            return {"run": None, "directory": None, "state": "waiting_for_authority",
                    "detail": renewal.get("detail"), "reserved": False}
        if renewal["state"] == "renewed":
            config = configuration(config_path)
        fingerprint = hashlib.sha256(canonical(config).encode()).hexdigest()
        if active and "overlapping_runs" not in vulnerabilities:
            if active["configuration"] != fingerprint:
                raise ValueError("unfinished run has another configuration; inspect it before changing scope")
            run, target = active["run"], Path(active["directory"])
        else:
            run = f"{name}-{state['next']:06d}"
            target = directory / run
            active = {"run": run, "directory": str(target), "configuration": fingerprint}
            state.update(next=state["next"] + 1, active=active)
            # Commit reservation BEFORE any invitation, grant or output operation.
            secret_file(state_path, state)
        sample_path = target / "controller" / "metrics.json"
        if sample_path.exists():
            read_bundle(sample_path)  # Refuse unsupported state before dispatch.
        result = runner(config_path, target, run)
        sample = state_json.document(read_bundle(sample_path), "metrics") if sample_path.exists() else {}
        evidence = sample.get("metrics", {}).get("runs", [{}])[0].get("effects", {})
        terminal = result["state"] in {"complete", "stopped"} and sample.get(
            "metrics", {}).get("runs", [{}])[0].get("outcome", {}).get("status") == "complete"
        if terminal and sample.get("available") and evidence.get("complete") and not any(
                e.get("reservation") == "held" for e in evidence.get("items", [])):
            state["active"] = None
            secret_file(state_path, state)
        return {"run": run, "directory": str(target), "state": "complete" if terminal else result["state"],
                "reserved": state["active"] is not None}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--name", default="weekly-report")
    parser.add_argument("--remote-host", help="use a previously paired Mac analyst through this LAN address")
    parser.add_argument("--share", type=Path, help="shared folder with the previously published Mac kit")
    parser.add_argument("--person", default="matt")
    parser.add_argument("--gateway-public-port", type=int, default=8753)
    parser.add_argument("--channel-public-port", type=int, default=8745)
    parser.add_argument("--channel-port", type=int, default=8744)
    parser.add_argument("--timeout", type=float)
    args = parser.parse_args(argv)
    if args.remote_host and not args.share:
        parser.error("--remote-host requires --share; publish/pair the Mac kit with easy first")
    # systemd SIGTERM unwinds worker cleanup. SIGKILL still leaves durable reservation.
    def terminate(signum, frame):
        raise KeyboardInterrupt
    previous = signal.signal(signal.SIGTERM, terminate)
    try:
        runner = (lambda c, d, r: execute_remote(c, d, r, host=args.remote_host, share=args.share,
            person=args.person, gateway_port=args.gateway_public_port, channel_port=args.channel_public_port,
            listen_port=args.channel_port, timeout=args.timeout)) if args.remote_host else execute
        result = tick(args.config, args.directory, args.name, runner=runner)
        print(json.dumps(result))
        return 0 if result["state"] == "complete" else 2
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"Schedule retained for inspection/resume: {type(exc).__name__}: {exc}")
        return 2
    except KeyboardInterrupt:
        print("Coordinator interrupted; next invocation resumes the same reserved run.")
        return 2
    finally:
        signal.signal(signal.SIGTERM, previous)


if __name__ == "__main__":
    raise SystemExit(main())
