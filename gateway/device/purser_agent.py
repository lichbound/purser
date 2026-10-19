#!/usr/bin/env python3
"""A remote agent's side of Purser: enroll with an invitation, then make signed calls.

Built on the SDK (`purser_client`, D27). Copy this file and the SDK's
`purser_client` folder side by side (or keep the repository's layout), and
install the `cryptography` package.

    python3 purser_agent.py enroll --gateway 192.168.1.20:8743 --code CODE --fingerprint HEX
    python3 purser_agent.py call obj.read '{"object": "obj-invoice"}'
    python3 purser_agent.py repl

Someone holding a handle with `derive` invites the agent (`agent.invite`)
and passes it the code and the gateway's certificate fingerprint. `enroll`
checks the fingerprint, makes the agent's own session key (it never
leaves this machine), redeems the code, and saves the agent's handle.
`call` sends one signed request; `repl` reads `op {json args}` lines.
Requests use the agent's handle unless `--handle` says otherwise.

A request whose reply is lost is never resent: the CLI says so, and you
repeat it yourself, with the same `idem` for an effect.
"""

from __future__ import annotations

import argparse
import json
import ssl
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "sdk")]

from purser_client import (Client, Identity, NotSent, PurserError, ReplyLost,  # noqa: E402
                           enroll as sdk_enroll)

DEFAULT_STATE = Path("purser-agent.json")


def enroll(gateway: str, code: str, fingerprint: str) -> Identity:
    """Redeem an invitation. Returns the agent's identity (keep it private)."""
    return sdk_enroll(gateway, code=code, fingerprint=fingerprint)


def call(client: Client, op: str, args: dict, handle: str | None) -> dict:
    """One request, reported as the wire reply would be: `ok` with a result, or the error."""
    try:
        return {"ok": True, "result": client.call(op, handle, **args)}
    except PurserError as exc:
        return {"ok": False, "error": {"code": exc.code, "reason": exc.reason,
                                       **({"decision": exc.decision} if exc.decision else {})}}
    except ReplyLost as exc:
        return {"ok": False, "lost": True,
                "error": {"code": "reply_lost", "reason": str(exc), "idem": exc.idem}}
    except NotSent as exc:
        return {"ok": False, "error": {"code": "not_sent", "reason": str(exc)}}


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
        try:
            identity = enroll(args.gateway, args.code, args.fingerprint)
        except ssl.SSLError as exc:
            sys.exit(f"Not enrolled: {exc}. The invitation's code wasn't sent.")
        except PurserError as exc:
            sys.exit(f"Enrollment refused: {exc}")
        identity.save(args.state)
        print(json.dumps({"peer": identity.peer, **identity.grant}, indent=1))
        return
    if not args.state.exists():
        sys.exit("Not enrolled yet. Run the enroll command first.")
    identity = Identity.load(args.state)
    with Client.remote(identity) as client:
        if args.cmd == "call":
            handle = {None: identity.handle, "none": None}.get(args.handle, args.handle)
            print(json.dumps(call(client, args.op, json.loads(args.args), handle), indent=1))
            return
        print(f"Signed in as {identity.peer}. Type: op {{json args}}  (Ctrl-D to quit)")
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            op, _, rest = line.partition(" ")
            try:
                print(json.dumps(call(client, op, json.loads(rest or "{}"), identity.handle), indent=1))
            except ValueError as exc:
                print(f"error: {exc}")


if __name__ == "__main__":
    main()
