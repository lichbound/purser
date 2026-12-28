#!/usr/bin/env python3
"""A remote agent's side of Purser: enroll with an invitation, then make signed calls.

Built on the SDK (`purser_client`, D27). Copy this file and the SDK's
`purser_client` folder side by side (or keep the repository's layout), and
install the `cryptography` package.

    python3 purser_agent.py connect
    python3 purser_agent.py enroll --gateway 192.168.1.20:8743 --code CODE --fingerprint HEX
    python3 purser_agent.py enroll --invitation invitation.json
    python3 purser_agent.py call obj.read '{"object": "obj-invoice"}'
    python3 purser_agent.py repl

`connect` is the short way (D36(5)): paste the string from the portal's
"Connect an agent". It makes the agent's key, enrolls, asks for the access picked
in the portal, and prints the line that adds Purser to Claude Code or another MCP
client. If it's interrupted, run it again with the same string.

Someone holding a handle with `derive` invites the agent (`agent.invite`)
and passes it the code and the gateway's certificate fingerprint, or the
invitation the portal's "Connect an agent" shows, as a JSON file. `enroll`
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
import shlex
import ssl
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "sdk")]

from purser_client.connect import parse as parse_connection  # noqa: E402
from purser_client import (GONE, CertificateRefused, Client, Identity, NotSent, PurserError,  # noqa: E402
                           ReplyLost, Unavailable, connect as sdk_connect, enroll as sdk_enroll)

DEFAULT_STATE = Path("purser-agent.json")
AGENTS = Path.home() / ".purser-agent"  # where `connect` keeps each agent's identity


def enroll(gateway: str, code: str, fingerprint: str) -> Identity:
    """Redeem an invitation. Returns the agent's identity (keep it private)."""
    return sdk_enroll(gateway, code=code, fingerprint=fingerprint)


def from_invitation(path: Path) -> tuple[str, str, str]:
    """The gateway address, code and certificate fingerprint in an invitation JSON file."""
    value = json.loads(path.read_text())
    if not isinstance(value, dict):
        raise ValueError("not an invitation")
    try:
        found = value["address"], value["code"], value["certificate_sha256"]
    except KeyError as exc:
        raise ValueError(f"the invitation has no {exc.args[0]}") from None
    if not all(isinstance(v, str) and v for v in found):
        raise ValueError("not an invitation")
    return found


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


def client_lines(peer: str, state: Path) -> list[str]:
    """How to add this agent to an MCP client. Nothing in it is secret."""
    server = Path(sys.modules["purser_client"].__file__).resolve().parents[1] / "purser_mcp"
    command = [sys.executable, str(server), "--identity", str(state), "--task", peer]
    return ["For Claude Code, run:", "",
            "  " + shlex.join(["claude", "mcp", "add", "--scope", "user", f"purser-{peer}", "--", *command]), "",
            "For another MCP client, add this to its settings:", "",
            json.dumps({"mcpServers": {f"purser-{peer}": {"command": command[0], "args": command[1:]}}}, indent=1)]


def connect(text: str | None, state: Path | None) -> None:
    if text is None:  # not in the command line: other programs can read those
        try:
            text = input("Paste the connection string from the portal: ")
        except EOFError:
            sys.exit("Not connected: no connection string given.")
    again = "run this again with the same string"
    try:
        peer = parse_connection(text)["peer"]
        if state is None:
            AGENTS.mkdir(mode=0o700, exist_ok=True)
            state = AGENTS / f"{peer}.json"
        identity, request = sdk_connect(text, state.absolute())
    except CertificateRefused as exc:
        sys.exit(f"Not connected: {exc}. The string's code wasn't sent.")
    except Unavailable as exc:
        sys.exit(f"Not finished: the gateway can't do this now ({exc}). In a few minutes, {again}.")
    except PurserError as exc:
        if exc.reason in GONE:
            sys.exit("Not connected: this agent was removed from Purser. Make a new string in the portal.")
        if state is not None and state.exists():
            sys.exit(f"Enrolled as {peer}, but the gateway refused the access you picked ({exc}). "
                     "The agent can still ask for access itself.")
        sys.exit(f"Not connected: the gateway refused ({exc}). Make a new string in the portal.")
    except (EOFError, OSError) as exc:  # the reply may be lost: the same string finishes it
        sys.exit(f"Not finished: {exc or 'the connection closed'}. Check that this computer can reach the gateway, "
                 f"then {again}.")
    except ValueError as exc:
        sys.exit(f"Not connected: {exc}.")
    print(f"Connected as {identity.peer}. Its identity is {state.absolute()}: keep it private.")
    if request is not None:
        print("It asked for the access you picked. Sign the request in the portal; the page there is waiting for it."
              if request["status"] == "pending" else f"The access you picked is {request['status']}.")
    print()
    print("\n".join(client_lines(identity.peer, state.absolute())))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--state", type=Path, help=f"the identity file (default: {DEFAULT_STATE}; for connect, "
                                               "~/.purser-agent/NAME.json)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("connect").add_argument("string", nargs="?", help="asked for if you leave it out")
    e = sub.add_parser("enroll")
    e.add_argument("--invitation", type=Path, help="the invitation JSON, in place of the three below")
    e.add_argument("--gateway", help="host:port")
    e.add_argument("--code")
    e.add_argument("--fingerprint", help="the gateway certificate's SHA-256")
    c = sub.add_parser("call")
    c.add_argument("op")
    c.add_argument("args", nargs="?", default="{}", help="the arguments, as JSON")
    c.add_argument("--handle", help="another handle; 'none' for no handle")
    sub.add_parser("repl")
    args = ap.parse_args()
    if not ssl.HAS_TLSv1_3:
        sys.exit(f"This Python's TLS library ({ssl.OPENSSL_VERSION}) can't do TLS 1.3, which the "
                 "gateway requires. Use a Python from python.org or Homebrew.")

    if args.cmd == "connect":
        return connect(args.string, args.state)
    args.state = args.state or DEFAULT_STATE

    if args.cmd == "enroll":
        given = (args.gateway, args.code, args.fingerprint)
        if args.invitation is not None:
            if any(given):
                sys.exit("Give --invitation, or --gateway, --code and --fingerprint, not both.")
            try:
                given = from_invitation(args.invitation)
            except (OSError, ValueError) as exc:
                sys.exit(f"Not enrolled: {exc}.")
        elif not all(given):
            sys.exit("Give --invitation, or all of --gateway, --code and --fingerprint.")
        if args.state.exists():
            sys.exit(f"{args.state} already holds an identity. Use another --state; never overwrite one.")
        try:
            identity = enroll(*given)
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
