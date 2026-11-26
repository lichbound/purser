#!/usr/bin/env python3
"""A stand-in for `systemd-creds encrypt|decrypt` (step 59), for machines without a TPM.

It behaves as systemd 255 does for what Purser asks, with the TPM simulated by a
secret in `$FAKE_TPM_DIR/tpm` (one per simulated machine):

- `encrypt --with-key=tpm2|auto|host --tpm2-pcrs=... --name=NAME - -`: with `tpm2`, fails
  unless the simulated TPM is present (`$FAKE_TPM_DIR/tpm` exists); `auto` and `host` use a
  host key instead when it isn't. The credential records the key kind, the name and the PCRs.
- `decrypt --name=NAME - -`: fails if the name differs (an empty name skips the check, as
  systemd does), or if the credential was sealed by another simulated TPM.

Every call's arguments are appended to `$FAKE_TPM_DIR/calls`. Never used by a real service.
"""

import base64
import hashlib
import hmac
import json
import os
import sys
from pathlib import Path


def main(argv) -> int:
    d = Path(os.environ["FAKE_TPM_DIR"])
    with open(d / "calls", "a") as log:
        log.write(json.dumps(argv) + "\n")
    verb, opts = argv[0], dict(a.split("=", 1) for a in argv[1:] if a.startswith("--"))
    data = sys.stdin.buffer.read()
    tpm = d / "tpm"
    if verb == "encrypt":
        kind = opts.get("--with-key", "auto")
        if kind == "tpm2" and not tpm.exists():
            print("Failed to create TPM2 context: Operation not supported", file=sys.stderr)
            return 1
        if kind in ("auto", "host"):
            kind = "tpm2" if tpm.exists() and kind == "auto" else "host"
        secret = tpm.read_bytes() if kind == "tpm2" else b"host-key"
        header = {"key": kind, "name": opts.get("--name", ""), "pcrs": opts.get("--tpm2-pcrs")}
        body = base64.b64encode(data).decode()
        mac = hmac.new(secret, json.dumps([header, body]).encode(), hashlib.sha256).hexdigest()
        sys.stdout.write(json.dumps({"h": header, "b": body, "m": mac}))
        return 0
    if verb == "decrypt":
        try:
            cred = json.loads(data)
        except ValueError:
            print(f"Failed to decrypt {data[:40]!r}", file=sys.stderr)  # echoes input, as a tool might
            return 1
        name = opts.get("--name", "")
        if name and cred["h"]["name"] != name:
            print("Embedded credential name does not match", file=sys.stderr)
            return 1
        secret = (tpm.read_bytes() if tpm.exists() else b"") if cred["h"]["key"] == "tpm2" else b"host-key"
        want = hmac.new(secret, json.dumps([cred["h"], cred["b"]]).encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(want, cred["m"]):
            print("Failed to unseal", file=sys.stderr)
            return 1
        sys.stdout.buffer.write(base64.b64decode(cred["b"]))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
