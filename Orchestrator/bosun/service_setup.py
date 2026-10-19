"""Operator-only enrollment. Never imported by the coordinator or scheduler.

Run once with --state SERVICE --person PERSON --recipient INBOX. Inputs are
explicit files, or harmless sample notes. Existing setup is never overwritten.
Credentials are configured separately with purser-admin, never read here.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from .channel import secret_file
from .client import WireClient, encode
from .workflow import Report

GATEWAY = Path(__file__).resolve().parents[2] / "gateway"
VULNERABILITIES = frozenset({"coordinator_operator_socket"})
MAX_LIFETIME = 7 * 86400


class Admin:
    """A subprocess boundary to the operator CLI; no gateway imports or sockets."""

    def __init__(self, state):
        self.state = Path(state).expanduser().resolve()

    def __call__(self, *arguments):
        result = subprocess.run([sys.executable, "-m", "purser.admin", "--state", str(self.state),
                                 *map(str, arguments)], cwd=GATEWAY, capture_output=True,
                                text=True, timeout=90, close_fds=True)
        if result.returncode:
            # The CLI's stdout can contain an invitation. Never echo it on error.
            raise RuntimeError(f"purser-admin {arguments[0]} failed: {result.stderr.strip()}")
        return json.loads(result.stdout)


def setup(state, directory, *, person, recipient, input_a=None, input_b=None,
          prefix="bosun", peer="bosun-coordinator", grant_recipient="approval-required@bosun.invalid",
          lifetime=MAX_LIFETIME, reports=7, model_endpoint="", model_calls=1, address=None,
          confirmed_send=False, vulnerabilities=()):
    """Create documents with doc add and persist only the coordinator's identity.

    An interrupted operator mutation is never silently repeated. The progress
    file names its phase and known root; the operator must inspect/revoke it.
    """
    if set(vulnerabilities) - VULNERABILITIES:
        raise ValueError("unknown service setup vulnerable control")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", prefix):
        raise ValueError("invalid document prefix")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", peer):
        raise ValueError("invalid coordinator peer")
    if not math.isfinite(lifetime) or not 60 < lifetime <= MAX_LIFETIME:
        raise ValueError("root lifetime must be over 60 seconds and at most 7 days")
    if type(reports) is not int or not 1 <= reports <= 100:
        raise ValueError("reports must be between 1 and 100")
    if recipient == grant_recipient and not confirmed_send:
        raise ValueError("in-grant real mail needs explicit --confirm-send")
    report = Report("pending", **{k: prefix + "-" + v for k, v in
        (("input_a", "input-a"), ("input_b", "input-b"), ("draft_a", "draft-a"),
         ("draft_b", "draft-b"), ("report", "report"))}, recipient=recipient,
        grant_recipient=grant_recipient, model_endpoint=model_endpoint, model_calls=model_calls)
    report.validate()
    directory = Path(directory).expanduser().resolve()
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(directory, 0o700)
    config_path, progress = directory / "coordinator.json", directory / "setup.json"
    if config_path.exists():
        raise ValueError("already enrolled; use coordinator.json (never reissue its identity)")
    # O_EXCL fences concurrent setup and fails closed after a lost operator reply.
    fd = os.open(progress, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    operator = Admin(state)
    known = {"phase": "starting", "state": str(operator.state), "person": person}

    def phase(value, **fields):
        known.update(phase=value, **fields)
        secret_file(progress, known)

    client = None
    try:
        phase("status")
        status = operator("status")
        endpoint = address or "127.0.0.1:" + status["remote"].rsplit(":", 1)[1]
        documents = {report.input_a: Path(input_a).read_bytes() if input_a else b"first input",
                     report.input_b: Path(input_b).read_bytes() if input_b else b"second input",
                     report.draft_a: b"", report.draft_b: b"", report.report: b""}
        for name, data in documents.items():
            if len(data) > 65536:
                raise ValueError("input exceeds report's 64 KiB bound")
            source = directory / (name + ".input")
            source.write_bytes(data)
            os.chmod(source, 0o600)
            phase("adding_document", object=name)
            operator("doc", "add", name, source)
        ops = "derive,read,write,send" + (",http" if model_endpoint else "")
        bounds = ["--ops", ops, "--objects", ",".join(report.objects()), "--expires-in", str(lifetime)]
        if model_endpoint:
            bounds += ["--endpoints", model_endpoint]
        phase("issuing_root")
        root = operator("root", "issue", "--holder", person, *bounds,
                        "--recipients", ",".join(sorted({recipient, grant_recipient})),
                        "--pool", f"{prefix}-effects={reports * (2 * model_calls + 1 if model_endpoint else 1)}")
        phase("inviting", root=root["grant"])
        # Leave time below the parent, as every narrower grant must do.
        bounds[bounds.index("--expires-in") + 1] = str(lifetime - 30)
        invitation = operator("root", "invite", root["grant"], "--name", peer,
                              *bounds, "--recipients", grant_recipient)
        if invitation["certificate_sha256"] != status["certificate_sha256"]:
            raise ValueError("invitation pin differs from service status")
        raw = Ed25519PrivateKey.generate().private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        secret_file(directory / "enrollment.json", {"key": encode(raw), "invitation": invitation,
                                                   "address": endpoint})
        phase("enrolling")
        client, enrolled = WireClient.enroll(endpoint, status["certificate_sha256"], invitation["code"],
                                             key_bytes=raw)
        if client.peer != peer:
            raise ValueError("enrolled coordinator differs from invited peer")
        client.negotiate()
        report_config = asdict(report)
        report_config.pop("parent")
        config = {"address": endpoint, "pin": status["certificate_sha256"], "peer": client.peer,
                  "key": encode(raw), "parent": enrolled["handle"], "effect_seconds": client.timing.bounds,
                  **report_config}
        if "coordinator_operator_socket" in vulnerabilities:
            config["operator_socket"] = str(operator.state / "operator.sock")
        secret_file(config_path, config)
        phase("complete")
        (directory / "enrollment.json").unlink()
        return config_path
    finally:
        if client:
            client.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--directory", type=Path, default=Path.home() / ".bosun" / "service")
    parser.add_argument("--person", required=True)
    parser.add_argument("--recipient", help="person's inbox; prompted if omitted")
    for name in ("input-a", "input-b"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--prefix", default="bosun")
    parser.add_argument("--peer", default="bosun-coordinator")
    parser.add_argument("--grant-recipient", default="approval-required@bosun.invalid")
    parser.add_argument("--lifetime", type=float, default=MAX_LIFETIME)
    parser.add_argument("--reports", type=int, default=7)
    parser.add_argument("--model-endpoint", default="", help="POST URL; credential already held by Purser")
    parser.add_argument("--model-calls", type=int, default=1)
    parser.add_argument("--address", help="coordinator's reachable service address, normally localhost")
    parser.add_argument("--confirm-send", action="store_true", help="explicitly allow in-grant unattended mail")
    args = vars(parser.parse_args(argv))
    args["recipient"] = args["recipient"] or input("Report recipient (your inbox): ").strip()
    args["confirmed_send"] = args.pop("confirm_send")
    path = setup(**args)
    print(f"Enrolled. Coordinator configuration: {path}")
    print("Interim authority expires; renewing it requires a new operator/person decision.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
