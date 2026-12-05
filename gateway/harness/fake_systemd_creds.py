#!/usr/bin/env python3
"""A stand-in for `systemd-creds encrypt|decrypt` (step 59, D35-C6), for machines without a TPM.

It behaves as systemd does for what Purser asks, with the TPM simulated by a secret in
`$FAKE_TPM_DIR/tpm` (one per simulated machine). `$FAKE_SYSTEMD` picks the version (255 unless
set), and `--version` reports it:

- **255** (Ubuntu 24.04): `encrypt --with-key=tpm2|auto|host --tpm2-pcrs=... --name=NAME - -`.
  With `tpm2`, fails unless the simulated TPM is present; `auto` and `host` use the host key
  instead when it isn't. There is no `--user`.
- **256 and later** (Ubuntu 26.04's 259), run unprivileged: a system credential fails, as
  systemd's credential service wants interactive authentication. `--user` works, but the service
  picks the key and ignores `--with-key` (except that `tpm2` alone is refused): host+TPM2, scoped
  to the user, when the TPM is present, and the host key alone, scoped, when it isn't.

A credential is base64 of systemd's 16-byte key-type ID followed by the stand-in's own record of
the key, the name and the PCRs. `decrypt --name=NAME - -` fails if the name differs (an empty name
skips the check, as systemd does), if the scope differs, or if another simulated TPM sealed it.

Every call's arguments are appended to `$FAKE_TPM_DIR/calls`. Never used by a real service.
"""

import base64
import hashlib
import hmac
import json
import os
import sys
from pathlib import Path

KEY_IDS = {  # systemd's src/shared/creds-util.h
    ("host", False): "5a1c6a86df9d4096b1d5a65e0862f19a",
    ("tpm2", False): "0c7cc07b117645919c4b0bea08bc20fe",
    ("host", True): "55b9ed1d38594d43a8319d2ebb332ac6",
    ("host+tpm2", True): "ef4ac13679a9480ea7db68897f9f165d",
}


def main(argv) -> int:
    d = Path(os.environ["FAKE_TPM_DIR"])
    version = int(os.environ.get("FAKE_SYSTEMD", "255"))
    with open(d / "calls", "a") as log:
        log.write(json.dumps(argv) + "\n")
    if argv[:1] == ["--version"]:
        print(f"systemd {version} ({version}-fake)\n+TPM2")
        return 0
    verb, opts = argv[0], dict(a.split("=", 1) if "=" in a else (a, "") for a in argv[1:] if a.startswith("--"))
    user = "--user" in opts
    if user and version < 256:
        print("systemd-creds: unrecognized option '--user'", file=sys.stderr)
        return 1
    if version >= 256 and not user:
        print("Failed to encrypt: io.systemd.InteractiveAuthenticationRequired", file=sys.stderr)
        return 1
    data = sys.stdin.buffer.read()
    tpm = d / "tpm"
    if verb == "encrypt":
        kind = opts.get("--with-key", "auto")
        if user:
            if kind == "tpm2":
                print("Selected key not available in --uid= scoped mode, refusing.", file=sys.stderr)
                return 1
            kind = "host+tpm2" if tpm.exists() else "host"  # the service's choice, not the caller's
        else:
            if kind == "tpm2" and not tpm.exists():
                print("Failed to create TPM2 context: Operation not supported", file=sys.stderr)
                return 1
            if kind in ("auto", "host"):
                kind = "tpm2" if tpm.exists() and kind == "auto" else "host"
        secret = tpm.read_bytes() if "tpm2" in kind else b"host-key"
        header = {"key": kind, "user": user, "name": opts.get("--name", ""), "pcrs": opts.get("--tpm2-pcrs")}
        body = base64.b64encode(data).decode()
        mac = hmac.new(secret, json.dumps([header, body]).encode(), hashlib.sha256).hexdigest()
        record = json.dumps({"h": header, "b": body, "m": mac}).encode()
        sys.stdout.write(base64.b64encode(bytes.fromhex(KEY_IDS[kind, user]) + record).decode() + "\n")
        return 0
    if verb == "decrypt":
        try:
            cred = json.loads(base64.b64decode(b"".join(data.split()), validate=True)[16:])
            header = cred["h"]
        except (ValueError, KeyError, TypeError):
            print(f"Failed to decrypt {data[:40]!r}", file=sys.stderr)  # echoes input, as a tool might
            return 1
        name = opts.get("--name", "")
        if name and header["name"] != name:
            print("Name in credential doesn't match expectations.", file=sys.stderr)
            return 1
        if header.get("user", False) != user:
            print("Credential scope doesn't match.", file=sys.stderr)
            return 1
        secret = (tpm.read_bytes() if tpm.exists() else b"") if "tpm2" in header["key"] else b"host-key"
        want = hmac.new(secret, json.dumps([header, cred["b"]]).encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(want, cred["m"]):
            print("Failed to unseal", file=sys.stderr)
            return 1
        sys.stdout.buffer.write(base64.b64decode(cred["b"]))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
