"""purser-admin: the operator's command line for a running Purser service (D28).

    python3 -m purser.admin [--state DIR] COMMAND ...

It speaks to the service's operator socket (`STATE/operator.sock`), which
takes operator operations only. Credentials are typed without echo and
never printed; handles never leave the gateway.

    status                                 what's running, the pin, the clock
    doc add OBJECT FILE [--name NAME]      add a document (version 1)
    credential set ORIGIN [--header H] [--idempotent [--window SECONDS]]
                                           store an HTTP origin's credential (asks for it)
    pair open PERSON                       open a 5-minute pairing window for a person
    root issue --holder H --ops a,b --expires-in S [--objects ...] [--recipients ...]
               [--endpoints ...] [--pool NAME=N ...]
                                           interim, until person-signed grants: a root grant
    root list                              root grants and their status
    root invite GRANT --name NAME --ops a,b --expires-in S [...]
                                           invite an agent under a root; prints its code and pin
    root revoke GRANT                      revoke a root grant and everything under it
    session revoke PEER                    cut off an agent's remote session
    reconcile                              settle what can be settled now
    pool NAME                              a budget's limit, reserved, and spent
"""

from __future__ import annotations

import argparse
import base64
import getpass
import itertools
import json
import socket
import sys
from pathlib import Path

from .wire import recv_frame, send_frame

_ids = itertools.count(1)


class AdminError(Exception):
    pass


def request(state: Path, op: str, **args) -> dict:
    path = state / "operator.sock"
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.connect(str(path))
    except OSError as exc:
        raise AdminError(f"no service at {path} ({exc.strerror}); is it running?") from None
    with sock:
        send_frame(sock, {"id": f"admin-{next(_ids)}", "op": op, "args": args})
        reply = recv_frame(sock)
    if not reply.get("ok"):
        error = reply.get("error") or {}
        raise AdminError(f"{op}: {error.get('code')}: {error.get('reason')}")
    return reply["result"]


def _list(text: str | None) -> list[str]:
    return [x for x in (text or "").split(",") if x]


def _pools(items: list[str]) -> dict:
    pools = {}
    for item in items or ():
        name, _, n = item.partition("=")
        if not name or not n.isdigit():
            raise AdminError(f"--pool takes NAME=N, not {item!r}")
        pools[name] = int(n)
    return pools


def _bounds(args) -> dict:
    bounds = {"ops": _list(args.ops), "expires_in": args.expires_in}
    for key in ("objects", "recipients", "endpoints"):
        if getattr(args, key):
            bounds[key] = _list(getattr(args, key))
    return bounds


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="purser-admin", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--state", type=Path, default=Path.home() / ".purser" / "service")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    doc = sub.add_parser("doc").add_subparsers(dest="sub", required=True).add_parser("add")
    doc.add_argument("object")
    doc.add_argument("file", type=Path)
    doc.add_argument("--name")
    cred = sub.add_parser("credential").add_subparsers(dest="sub", required=True).add_parser("set")
    cred.add_argument("origin")
    cred.add_argument("--header", default="Authorization")
    cred.add_argument("--idempotent", action="store_true",
                      help="the service honors Idempotency-Key, so an uncertain request may be resent")
    cred.add_argument("--window", type=float,
                      help="seconds the service keeps a key (Stripe: 86400); no resend after it")
    pair = sub.add_parser("pair").add_subparsers(dest="sub", required=True).add_parser("open")
    pair.add_argument("person")
    root = sub.add_parser("root").add_subparsers(dest="sub", required=True)
    issue = root.add_parser("issue")
    issue.add_argument("--holder", required=True)
    invite = root.add_parser("invite")
    invite.add_argument("grant")
    invite.add_argument("--name", required=True)
    for p in (issue, invite):
        p.add_argument("--ops", required=True)
        p.add_argument("--expires-in", type=float, required=True)
        p.add_argument("--objects")
        p.add_argument("--recipients")
        p.add_argument("--endpoints", help="comma-separated, each like 'POST https://api.example/v1/x'")
    issue.add_argument("--pool", action="append", help="NAME=N, repeatable")
    root.add_parser("list")
    revoke = root.add_parser("revoke")
    revoke.add_argument("grant")
    session = sub.add_parser("session").add_subparsers(dest="sub", required=True).add_parser("revoke")
    session.add_argument("peer")
    sub.add_parser("reconcile")
    pool = sub.add_parser("pool")
    pool.add_argument("name")
    args = ap.parse_args(argv)
    state = args.state.expanduser()

    try:
        if args.cmd == "status":
            result = request(state, "status")
        elif args.cmd == "doc":
            result = request(state, "store.create", object=args.object,
                             data=base64.b64encode(args.file.read_bytes()).decode(),
                             **({"name": args.name} if args.name else {}))
            result = {"added": args.object}
        elif args.cmd == "credential":
            value = getpass.getpass(f"{args.header} value for {args.origin} (not shown): ")
            if not value:
                raise AdminError("no credential given; nothing stored")
            request(state, "http.credential", origin=args.origin, header=args.header, value=value,
                    idempotent=args.idempotent,
                    **({"window": args.window} if args.window is not None else {}))
            result = {"stored": args.origin, "header": args.header, "idempotent": args.idempotent,
                      "window": args.window}
        elif args.cmd == "pair":
            result = request(state, "pair.open", peer=args.person)
        elif args.cmd == "root" and args.sub == "issue":
            result = request(state, "root.issue", holder=args.holder, pools=_pools(args.pool),
                             **_bounds(args))
        elif args.cmd == "root" and args.sub == "invite":
            result = request(state, "root.invite", grant=args.grant, name=args.name, **_bounds(args))
        elif args.cmd == "root" and args.sub == "list":
            result = request(state, "root.list")
        elif args.cmd == "root" and args.sub == "revoke":
            result = request(state, "root.revoke", grant=args.grant)
            result = {"revoked": args.grant}
        elif args.cmd == "session":
            request(state, "session.revoke", peer=args.peer)
            result = {"revoked": args.peer}
        elif args.cmd == "reconcile":
            result = request(state, "reconcile")
        else:
            result = request(state, "pool", pool=args.name)
    except AdminError as exc:
        print(f"purser-admin: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
