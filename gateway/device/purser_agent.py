#!/usr/bin/env python3
"""A remote agent's side of Purser: enroll with an invitation, then make signed calls.

Standalone apart from purser_person.py beside it (the shared wire code),
and the `cryptography` package.

    python3 purser_agent.py enroll --gateway 192.168.1.20:8743 --code CODE --fingerprint HEX
    python3 purser_agent.py call obj.read '{"object": "obj-invoice"}'
    python3 purser_agent.py repl

Someone holding a handle with `derive` invites the agent (`agent.invite`)
and passes it the code and the gateway's certificate fingerprint. `enroll`
checks the fingerprint, makes the agent's own session key (it never
leaves this machine), redeems the code, and saves the agent's handle.
`call` sends one signed request; `repl` reads `op {json args}` lines.
Requests use the agent's handle unless `--handle` says otherwise.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import ssl
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from purser_person import (Gateway, connect, fetch_certificate, recv_frame,  # noqa: E402
                           send_frame)

DEFAULT_STATE = Path("purser-agent.json")


def enroll(gateway: str, code: str, fingerprint: str) -> dict:
    """Redeem an invitation. Returns the agent's state (keep it private)."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import (Encoding, NoEncryption,
                                                              PrivateFormat, PublicFormat)
    pem, seen = fetch_certificate(gateway)
    if seen != fingerprint.replace(" ", "").replace(":", "").lower():
        raise RuntimeError(f"the gateway's certificate is {seen}, not the one in the invitation")
    key = Ed25519PrivateKey.generate()
    host, port = gateway.rsplit(":", 1)
    sock = connect(host, int(port), pem)
    try:
        recv_frame(sock)  # the connection's challenge; enrolling doesn't need it
        public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        send_frame(sock, {"enroll": {"code": code,
                                     "session_key": base64.b64encode(public).decode()}})
        reply = recv_frame(sock)
    finally:
        sock.close()
    if "enrolled" not in reply:
        raise RuntimeError(f"enrollment refused: {reply.get('error')}")
    handle = {k: v for k, v in reply.items() if k != "enrolled"}
    return {"gateway": gateway, "certificate": pem, "peer": reply["enrolled"],
            "handles": [handle],
            "session_key": base64.b64encode(key.private_bytes(
                Encoding.Raw, PrivateFormat.Raw, NoEncryption())).decode()}


def save(state: dict, path: Path) -> None:
    path.write_text(json.dumps(state, indent=1))
    os.chmod(path, 0o600)


def call(gw: Gateway, op: str, args: dict, handle: str | None) -> dict:
    return gw.call(op, handle, **args)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--state", type=Path, default=DEFAULT_STATE)
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("enroll")
    e.add_argument("--gateway", required=True, help="host:port")
    e.add_argument("--code", required=True)
    e.add_argument("--fingerprint", required=True, help="the gateway certificate's SHA-256")
    c = sub.add_parser("call")
    c.add_argument("op")
    c.add_argument("args", nargs="?", default="{}", help="the arguments, as JSON")
    c.add_argument("--handle", help="another handle; 'none' for no handle")
    sub.add_parser("repl")
    args = ap.parse_args()
    if not ssl.HAS_TLSv1_3:
        sys.exit(f"This Python's TLS library ({ssl.OPENSSL_VERSION}) can't do TLS 1.3, which the "
                 "gateway requires. Use a Python from python.org or Homebrew.")

    if args.cmd == "enroll":
        state = enroll(args.gateway, args.code, args.fingerprint)
        save(state, args.state)
        print(json.dumps({"peer": state["peer"], **state["handles"][0]}, indent=1))
        return
    if not args.state.exists():
        sys.exit("Not enrolled yet. Run the enroll command first.")
    gw = Gateway(json.loads(args.state.read_text()))
    if args.cmd == "call":
        handle = {None: gw.handle, "none": None}.get(args.handle, args.handle)
        print(json.dumps(call(gw, args.op, json.loads(args.args), handle), indent=1))
        return
    print(f"Signed in as {gw.state['peer']}. Type: op {{json args}}  (Ctrl-D to quit)")
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        op, _, rest = line.partition(" ")
        try:
            print(json.dumps(call(gw, op, json.loads(rest or "{}"), gw.handle), indent=1))
        except (ValueError, OSError, ConnectionError) as exc:
            print(f"error: {exc}")


if __name__ == "__main__":
    main()
