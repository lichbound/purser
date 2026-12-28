"""purser-admin: the operator's command line for a running Purser service (D28).

    python3 -m purser.admin [--state DIR] COMMAND ...

It speaks to the service's operator socket (`STATE/operator.sock`), which
takes operator operations only. Credentials are typed without echo and
never printed; handles never leave the gateway.

    init [--answers FILE] [--json]         a new service's first configuration: checks the machine,
                                           asks, validates, writes service.json; prints any system
                                           commands for you to run and never runs them (D35)
    setup                                  a new gateway from start to finish: lists the system changes
                                           it needs and makes them on one yes, asks three questions,
                                           starts the service, signs in your phone and checks the
                                           result; stop at any point and run it again (D36)
    status                                 what's running, the pin, the clock
    check [--json]                         is it set up right? works with or without a running
                                           service; read-only; exits 1 if anything fails
    clock confirm                          after the machine restarts, if it has no network time: shows
                                           its time, and on your yes lets grants and approvals go on (D7)
    doc add OBJECT FILE [--name NAME] [--owner PERSON]
                                           add a document (version 1) owned by a person (D31)
    doc own --owner PERSON [OBJECT ...]    give unowned documents an owner (all unowned if none named)
    doc list                               documents, owners and shares (no content)
    mount add NAME PATH --owner PERSON     map a real directory: each plain file is a document NAME:path
    mount sync NAME                        import new files and record outside edits
    mount list                             mapped directories and their file counts
    credential set ORIGIN [--header H] [--idempotent [--window SECONDS]]
                                           store an HTTP origin's credential (asks for it)
    person add PERSON [--may-email LIST] [--json]
                                           give a person access: asks whom their agents may email,
                                           makes their link and prints the message to send them, waits,
                                           then asks you to compare the fingerprint their phone shows
                                           (D35(3), D36(4)); refuses anyone already enrolled
    person pending PERSON                  first keys waiting for your confirmation
    person confirm PERSON DEVICE FINGERPRINT
                                           confirm one, having compared its fingerprint
    person decline PERSON DEVICE           discard one
    pair open PERSON                       open a 5-minute pairing window for a person (the helper's;
                                           for someone already enrolled, this starts a recovery)
    envelope show [PERSON]                 a person's recipient and endpoint envelope (D31(4)), or everyone's
    envelope change PERSON [--add-endpoint 'METHOD URL' ...] [--remove-endpoint 'METHOD URL' ...]
                           [--add-recipient R ...] [--remove-recipient R ...]
                                           change it on the running service: checked as service.json is at
                                           start, saved there (the old file kept as service.json.prev), then
                                           live. A removed entry is refused at its next use; an added one is
                                           usable only once the person approves a root that names it (D35-C7)
    root issue --holder H --ops a,b --expires-in S [--objects ...] [--recipients ...]
               [--endpoints ...] [--pool NAME=N ...]
                                           interim, until person-signed grants: a root grant
    root list                              root grants and their status
    root invite GRANT --name NAME --ops a,b --expires-in S [...]
                                           invite an agent under a root; prints its code and pin
    root revoke GRANT                      revoke a root grant and everything under it
    session revoke PEER                    cut off an agent's remote session
    reconcile                              settle what can be settled now
    snapshot DIR                           copy the running service's state to a new directory: the
                                           database and documents together, its certificate, and (lab
                                           `file` Locker only) the Locker key; a tpm snapshot restores
                                           only on this machine (D35-C3)
    upgrade TAG [--no-fetch] [--no-service] [--json]
                                           move the service to a release: check, snapshot, stop,
                                           check out the tag, start, check again; on failure the code
                                           goes back, and a restore is printed, never run (D35-C4)
    restore DIR [--previous-lost] [--json] with the service stopped: check the snapshot, move the
                                           current state aside, put the snapshot in its place, and
                                           end every grant and anything waiting from before;
                                           revocations made since carry forward (D35-C3)
    pool NAME                              a budget's limit, reserved, and spent

  Watching (read-only):
    watch [--from N]                       a live feed: one line per journal entry
    grants | effects | approvals | agents  the operator's views, as JSON
    pane [--port 8760]                     the read-only operator pane on localhost
"""

from __future__ import annotations

import argparse
import base64
import getpass
import itertools
import json
import socket
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

from . import mail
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


def describe(e: dict) -> str:
    """One journal entry as a line a person can read."""
    kind, did = e["kind"], e.get("id", "")
    who = e.get("peer") or e.get("holder") or ""
    if kind == "deny":
        return f"{did}  DENIED   {who} {e.get('op', '')}: {e.get('reason')}"
    if kind == "mail":
        m = e.get("mail", {})
        return f"{did}  mail     {who} -> {', '.join(m.get('to', []))}: {m.get('subject', '')!r}"
    if kind == "http" or "http" in e:  # an HTTP effect is journaled as a send with its request
        h = e.get("http", {})
        return f"{did}  http     {who} {h.get('method')} {h.get('url')}"
    if kind == "send":
        return f"{did}  send     {who} -> {e.get('recipient')}"
    if kind == "write":
        return f"{did}  write    {who} {e.get('object')} v{e.get('version')}"
    if kind == "outcome":
        extra = f" (by {e['evidence']})" if e.get("evidence") else ""
        return f"{did}  outcome  {e.get('decision')}: {e.get('status')}{extra}"
    if kind == "mail_answer":
        return f"{did}  receipt  {e.get('decision')}: {e.get('receipt')}"
    if kind == "http_answer":
        return f"{did}  answer   {e.get('decision')}: HTTP {e.get('http_status')} ({e.get('service')})"
    if kind == "derive":
        return f"{did}  derive   {e.get('parent')} -> {e.get('child')} for {e.get('holder')}"
    if kind in ("invite", "invite_redeemed", "invite_cancelled", "invite_reissued"):
        return f"{did}  {kind:<8} {e.get('peer') or e.get('by', '')} ({e.get('invite')})"
    if kind == "revoke":
        return f"{did}  revoke   {e.get('grant')} by {e.get('by')}"
    if kind == "approval_request":
        return f"{did}  ask      {who} asks approval {e.get('approval')} for {e.get('approval_op')}"
    if kind == "approval":
        return f"{did}  approval {e.get('approval')}: {e.get('status')}"
    if kind == "operator":
        return f"{did}  operator {e.get('action')} {e.get('grant') or e.get('origin') or e.get('object') or e.get('peer') or ''}".rstrip()
    if kind == "operator_refused":
        return f"{did}  REFUSED  operator asked for {e.get('op')}"
    return f"{did}  {kind:<8} " + json.dumps({k: v for k, v in e.items() if k not in ("id", "kind", "seq")})


def watch(state: Path, start: int = 0, poll: float = 1.0, once: bool = False) -> None:
    after = start
    while True:
        page = request(state, "view.journal", after=after, limit=500)
        for e in page["entries"]:
            print(describe(e), flush=True)
        after = page["last"]
        if once and not page["more"]:
            return
        if not page["more"]:
            time.sleep(poll)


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
    if args.accounts is not None:
        bounds["accounts"] = _list(args.accounts)
    return bounds


def _init(state: Path, args) -> int:
    """`init`: a guided first configuration; no service needed, and none may exist yet (D35(2))."""
    from . import init
    vulns = args.vulns
    unknown = set(vulns) - init.VULNERABILITIES
    if unknown:
        print(f"purser-admin: unknown init vulnerabilities {sorted(unknown)}", file=sys.stderr)
        return 1
    say = (lambda *a: print(*a, file=sys.stderr)) if args.json else print

    def ask(prompt, default):
        try:
            text = input(f"{prompt} [{default}]: " if default else f"{prompt}: ")
        except EOFError:
            raise init.InitError("no answer given; nothing was written") from None
        return text.strip() or default

    try:
        host = init.probe(args.platform, vulns)
        if args.answers is not None:
            answers = json.loads(args.answers.read_text())
        else:
            init._refuse_existing(state.expanduser(), vulns)  # before asking anything
            for line in init.lines({"prerequisites": init.prerequisites(host)}):
                say(line)
            say("")
            answers = init.interview(host, ask, say)
        result = init.run(state, answers, host, vulns)
    except init.InitError as exc:
        failed = {"error": str(exc), "prerequisites": exc.items, "fixes": exc.fixes}
        if args.json:
            print(json.dumps(failed, indent=1))
        else:
            for line in init.lines(failed):
                print(line, file=sys.stderr)
            print(f"purser-admin init: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError) as exc:
        print(f"purser-admin init: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=1) if args.json else "\n".join(init.lines(result)))
    return 0


def confirm_clock(state: Path, ask, say, vulns=()) -> bool:
    """After a reboot only the wall clock knows how long the machine was off, so a person looks at it
    before grants and approvals go on (D7). True: the clock is certain now."""
    if request(state, "status")["clock"]["certain"]:
        return True
    say("This machine restarted, so Purser paused grants and approvals: only the machine's own clock knows how long "
        "it was off, and a wrong one could keep a grant alive too long. It goes on by itself once network time "
        "agrees, which hasn't happened yet.")
    say(f"\nIt says it is now  {time.strftime('%A %d %B %Y, %H:%M %Z')}\n")
    if ask("Is that right? (yes/no)", "no").strip().lower() not in ("y", "yes") \
            and "clock_confirmed_without_yes" not in vulns:
        return False
    request(state, "clock.confirm")  # harmless if network time was first
    say("Confirmed. Grants that ran out while it was off have ended; the others work again.")
    return True


def _clock_confirm(state: Path, vulns=()) -> int:
    def ask(prompt, default):
        try:
            return input(f"{prompt} [{default}]: ") or default
        except EOFError:
            return default

    if request(state, "status")["clock"]["certain"]:
        print("The clock is already certain; there is nothing to confirm.")
        return 0
    if confirm_clock(state, ask, print, vulns):
        return 0
    print("Not confirmed; everything stays paused. Correct the machine's time (see `timedatectl`), then run this "
          "again.", file=sys.stderr)
    return 1


def _recipients(text: str) -> list[str]:
    return [r for r in text.replace(" ", "").split(",") if r]


def _wrong_recipient(recipients) -> str | None:
    """What is wrong with the first entry that can't be used, in plain words. The service checks them again."""
    for entry in recipients or ():
        try:
            entry = mail.normalize_entry(entry)
        except mail.MailError:
            return f"{entry!r} is not an email address, or @domain"
        if mail.is_pattern(entry) and entry[1:] in mail.PUBLIC_PROVIDERS:
            return f"{entry} would be everyone who uses {entry[1:]}; name the addresses instead"
    return None


def _person_add(state: Path, args) -> int:
    """Their limits, their link and the message to send them, in one command (D36(4))."""
    out = sys.stderr if args.json else sys.stdout
    if request(state, "person.pending", person=args.person).get("enrolled"):
        raise AdminError("person.add: denied: already_enrolled")  # before asking anything
    limits = request(state, "envelope.show")
    recipients = None if args.may_email is None else _recipients(args.may_email)
    if recipients is None and limits["signed_requests"] and args.person not in limits["envelopes"] and not args.json:
        while recipients is None:
            print(f"Who may {args.person}'s agents email? Addresses, or @domain for everyone at one, with commas "
                  "between them (blank: no one yet): ", end="", file=out, flush=True)
            line = sys.stdin.readline()
            if not line:
                raise AdminError("no answer; nothing was changed. --may-email LIST answers it (an empty LIST: no one)")
            recipients = _recipients(line.strip())
            wrong = _wrong_recipient(recipients)
            if wrong:
                print(f"{wrong}. Please answer again.", file=out, flush=True)
                recipients = None
    wrong = _wrong_recipient(recipients)
    if wrong:
        raise AdminError(f"{wrong}. Nothing was changed")
    while True:
        result = enroll_person(state, args.person, out, args.poll, recipients=recipients, message=True)
        if result["status"] != "no_key" or args.json:
            break
        print("Make a new link? [Y/n] ", end="", file=out, flush=True)
        answer = sys.stdin.readline()
        if not answer or answer.strip().lower() in ("n", "no"):
            break
    if args.json:
        print(json.dumps(result))
    return 0 if result["status"] == "active" else 1


def welcome(person: str, portal: str, link: str, minutes: float) -> list[str]:
    """The message the operator sends a new person: how to reach the portal, sign in and be confirmed."""
    tailnet = (urlparse(portal).hostname or "").endswith(".ts.net")
    reach = ("Install Tailscale on your phone, sign in, and accept my invitation: PASTE YOUR SHARE LINK HERE"
             if tailnet else f"Connect your phone to the network {portal} is on.")
    return [f"Hi {person}, you have access to Purser, which lets your AI agents act for you within limits you sign.",
            f"1. {reach}",
            f"2. Within {minutes:.0f} minutes of this message, open this on your phone and make a passkey: {link}",
            "3. Call me and read me the fingerprint it shows. I confirm it, and you can sign in.",
            f"To connect an agent after that, open {portal} and choose Agents, then Connect an agent."]


def enroll_person(state: Path, person: str, out, poll: float = 1.0, *, recipients=None,
                  message: bool = False) -> dict:
    """Open a portal-only window, show its link, wait for the first key, and confirm it only
    on the operator's yes to the fingerprint the phone shows (D20, D35(3)). `recipients` sets a
    new person's limits with it; `message` prints what to send them (D36(4))."""
    from .qr import qr_matrix, terminal

    def say(text=""):
        print(text, file=out, flush=True)

    before = {k["device"] for k in request(state, "person.pending", person=person)["pending"]}
    opened = request(state, "person.add", person=person,
                     **({} if recipients is None else {"recipients": recipients}))
    if not opened.get("portal"):
        raise AdminError("person.add: the service gave no portal origin")
    link = f"{opened['portal']}/#enroll={opened['code']}"
    say(f"Open this on {person}'s phone (or scan it). It works once, for "
        f"{opened['expires_in'] / 60:.0f} minutes:\n")
    say(f"  {link}\n")
    try:
        say(terminal(qr_matrix(link)))
    except UnicodeEncodeError:  # a terminal without UTF-8: the link alone
        say("(This terminal can't show the QR code; type the link instead.)")
    if message:
        if (urlparse(opened["portal"]).hostname or "").endswith(".ts.net"):
            say("\nFirst share this machine with them in Tailscale's admin console (Machines, this machine, Share), "
                "which gives you a link and keeps them out of the rest of your network.")
        say(f"\nThe message to send {person}. The link in it is only for them:\n")
        for line in welcome(person, opened["portal"], link, opened["expires_in"] / 60):
            say(f"  {line}")
    say("\nWaiting for the passkey...")
    deadline = time.monotonic() + opened["expires_in"] + 5
    found = []
    while time.monotonic() < deadline:
        found = [k for k in request(state, "person.pending", person=person)["pending"]
                 if k["device"] not in before]  # only a key made with this run's link
        if found:
            break
        time.sleep(poll)
    if not found:
        say("No passkey arrived, and the link has expired." + ("" if message else " Run person add again."))
        return {"person": person, "status": "no_key", "detail": "the link expired unused"}
    key = found[0]
    named = f' (it calls itself "{key["label"]}")' if key.get("label") else ""
    say(f"\nA passkey arrived as {key['device']}{named}.")
    say(f"The phone shows a fingerprint. It must be exactly:  {key['fingerprint']}")
    if message:
        say(f"Have {person} read it to you, in a call: a message could come from someone else.")
    print("Same on the phone? [y/N] ", end="", file=out, flush=True)
    answer = sys.stdin.readline().strip().lower()
    if answer not in ("y", "yes"):
        request(state, "person.decline", person=person, device=key["device"])
        say("Not confirmed: that key is discarded and never becomes active.")
        return {"person": person, "device": key["device"], "status": "not_confirmed"}
    result = request(state, "person.confirm", person=person, device=key["device"],
                     fingerprint=key["fingerprint"])
    say(f"Confirmed: {person} can sign in at {opened['portal']} with that passkey.")
    return result


def _upgrade(state: Path, args) -> int:
    from .upgrade import Upgrade, UpgradeError
    say = (lambda text: print(text, file=sys.stderr)) if args.json else print
    try:
        result = Upgrade(state, args.tag, fetch=not args.no_fetch, service=not args.no_service, say=say,
                         vulns=args.vulns, ready_seconds=args.ready_seconds).run()
    except UpgradeError as exc:
        print(f"purser-admin: not upgraded: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, indent=1))
    elif result["upgraded"]:
        print(f"Upgraded to {result['upgraded']} (schema {result['schema']['before']} -> "
              f"{result['schema']['after']}). The snapshot from before is {result['snapshot']}.")
    return 0 if result["upgraded"] else 1


def _restore(state: Path, args) -> int:
    from .snapshot import SnapshotError, restore
    try:
        result = restore(state, args.dir.expanduser(), previous_lost=args.previous_lost,
                         vulns=args.vulns)
    except SnapshotError as exc:
        print(f"purser-admin: not restored: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, indent=1))
        return 0
    print(f"Restored {result['restored']} from the snapshot of {result['snapshot_utc']}.")
    if result["aside"]:
        print(f"The state it replaced is kept at {result['aside']}. Nothing was deleted.")
    ended = result["ended"]
    print(f"Ended: {ended.get('grants', 0)} grants, {ended.get('approvals', 0)} approvals, "
          f"{ended.get('invitations', 0)} invitations and everything else that was waiting.")
    if result["previous_lost"]:
        print("Restored without the state it replaces: revocations made since the snapshot are unknown. "
              "Each person is asked, in the portal, to remove any device they had removed since.")
    print("Start the service, run `purser-admin check`, and have each agent ask for fresh authority.")
    return 0


def main(argv=None, vulns=()) -> int:
    """`vulns` are vulnerable controls, for tests only (testsupport/lab_switches.py): no argument sets them."""
    ap = argparse.ArgumentParser(prog="purser-admin", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--state", type=Path, default=Path.home() / ".purser" / "service")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    sub.add_parser("setup")
    sub.add_parser("check").add_argument("--json", action="store_true", help="the report as JSON")
    init = sub.add_parser("init")
    init.add_argument("--answers", type=Path, help="answers as JSON instead of questions")
    init.add_argument("--json", action="store_true", help="the result as JSON")
    init.add_argument("--platform", choices=("wsl", "linux"), help=argparse.SUPPRESS)  # tests only
    docs = sub.add_parser("doc").add_subparsers(dest="sub", required=True)
    doc = docs.add_parser("add")
    doc.add_argument("object")
    doc.add_argument("file", type=Path)
    doc.add_argument("--name")
    doc.add_argument("--owner", help="the person who owns it; required after signed-mode cutover")
    own = docs.add_parser("own")
    own.add_argument("objects", nargs="*", help="unowned objects (default: every unowned object)")
    own.add_argument("--owner", required=True)
    docs.add_parser("list")
    mounts = sub.add_parser("mount").add_subparsers(dest="sub", required=True)
    mount_add = mounts.add_parser("add")
    mount_add.add_argument("name")
    mount_add.add_argument("path")
    mount_add.add_argument("--owner", required=True, help="the person who owns its files (D31)")
    mounts.add_parser("sync").add_argument("name")
    mounts.add_parser("list")
    cred = sub.add_parser("credential").add_subparsers(dest="sub", required=True).add_parser("set")
    cred.add_argument("origin")
    cred.add_argument("--header", default="Authorization")
    cred.add_argument("--idempotent", action="store_true",
                      help="the service honors Idempotency-Key, so an uncertain request may be resent")
    cred.add_argument("--window", type=float,
                      help="seconds the service keeps a key (Stripe: 86400); no resend after it")
    account = sub.add_parser("account").add_subparsers(dest="sub", required=True)
    add = account.add_parser("add")
    add.add_argument("name")
    add.add_argument("--kind", choices=["http", "mail"], default="http")
    add.add_argument("--origin")
    add.add_argument("--header", default="Authorization")
    add.add_argument("--config", type=Path, help="mail config read inside Purser")
    add.add_argument("--policy", type=Path, help="service policy JSON: people, ops, endpoints")
    add.add_argument("--budget", type=int, help="required finite shared pool for a new service account")
    add.add_argument("--idempotent", action="store_true")
    add.add_argument("--window", type=float)
    add.add_argument("--idem", help="stable ID for an owner-signed request")
    account.add_parser("list")
    rotate = account.add_parser("rotate")
    rotate.add_argument("name")
    rotate.add_argument("--idempotent", action=argparse.BooleanOptionalAction, default=None)
    rotate.add_argument("--window", type=float)
    rotate.add_argument("--clear-window", action="store_true")
    rotate.add_argument("--idem")
    adopt = account.add_parser("adopt")
    adopt.add_argument("name")
    adopt.add_argument("--idem")
    revoke_account = account.add_parser("revoke")
    revoke_account.add_argument("name")
    policy_account = account.add_parser("policy")
    policy_account.add_argument("name")
    policy_account.add_argument("--policy", type=Path, required=True)
    policy_account.add_argument("--budget", type=int)
    import_mail = account.add_parser("import-mail")
    import_mail.add_argument("--owner", required=True)
    import_mail.add_argument("--from", dest="source", type=Path, required=True)
    import_mail.add_argument("--label", default="icloud-mail")
    import_mail.add_argument("--idem")
    pair = sub.add_parser("pair").add_subparsers(dest="sub", required=True).add_parser("open")
    pair.add_argument("person")
    person = sub.add_parser("person").add_subparsers(dest="sub", required=True)
    person_add = person.add_parser("add")
    person_add.add_argument("person")
    person_add.add_argument("--may-email", metavar="LIST",
                            help="whom their agents may email, instead of the question: addresses or @domain, "
                                 "with commas between them; empty for no one yet")
    person_add.add_argument("--json", action="store_true", help="prompts to stderr, the result as JSON")
    person_add.add_argument("--poll", type=float, default=1.0, help=argparse.SUPPRESS)
    person.add_parser("pending").add_argument("person")
    person_confirm = person.add_parser("confirm")
    person_confirm.add_argument("person")
    person_confirm.add_argument("device")
    person_confirm.add_argument("fingerprint", nargs="+", help="as the phone shows it, e.g. ABCD 1234 ...")
    person_decline = person.add_parser("decline")
    person_decline.add_argument("person")
    person_decline.add_argument("device")
    sub.add_parser("clock").add_subparsers(dest="sub", required=True).add_parser("confirm")
    envelope = sub.add_parser("envelope").add_subparsers(dest="sub", required=True)
    envelope.add_parser("show").add_argument("person", nargs="?")
    env_change = envelope.add_parser("change")
    env_change.add_argument("person")
    for verb in ("add", "remove"):
        for field in ("endpoint", "recipient"):
            env_change.add_argument(f"--{verb}-{field}", dest=f"{verb}_{field}s", action="append", default=[],
                                    metavar="'METHOD URL'" if field == "endpoint" else "ADDRESS|@DOMAIN")
    root = sub.add_parser("root").add_subparsers(dest="sub", required=True)
    issue = root.add_parser("issue")
    issue.add_argument("--holder", required=True)
    invite = root.add_parser("invite")
    invite.add_argument("grant")
    invite.add_argument("--name", required=True)
    for p in (issue, invite):
        p.add_argument("--ops", required=True)
        p.add_argument("--expires-in", type=float, required=True)
        p.add_argument("--accounts", help="comma-separated owner/label names; omitted on invite inherits")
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
    sub.add_parser("snapshot").add_argument("dir", type=Path)
    up = sub.add_parser("upgrade")
    up.add_argument("tag")
    up.add_argument("--no-fetch", action="store_true", help="use the tags already here")
    up.add_argument("--no-service", action="store_true",
                    help="don't run systemctl: you stop and start the service when asked")
    up.add_argument("--json", action="store_true")
    up.add_argument("--ready-seconds", type=float, default=60.0, help=argparse.SUPPRESS)  # tests only
    rest = sub.add_parser("restore")
    rest.add_argument("dir", type=Path)
    rest.add_argument("--previous-lost", action="store_true",
                      help="the current state is gone or unreadable: restore without carrying its revocations")
    rest.add_argument("--json", action="store_true")
    pool = sub.add_parser("pool")
    pool.add_argument("name")
    w = sub.add_parser("watch")
    w.add_argument("--from", dest="start", type=int, default=0, help="journal position to start after")
    w.add_argument("--once", action="store_true", help="print what's there and stop")
    for name in ("grants", "effects", "approvals", "agents"):
        sub.add_parser(name)
    pane = sub.add_parser("pane")
    pane.add_argument("--port", type=int, default=8760)
    args = ap.parse_args(argv)
    args.vulns = list(vulns)
    state = args.state.expanduser()

    if args.cmd == "init":
        return _init(state, args)

    if args.cmd == "setup":
        from .setup import main as setup
        return setup(state, vulns)

    if args.cmd == "restore":
        return _restore(state, args)

    if args.cmd == "upgrade":
        return _upgrade(state, args)

    if args.cmd == "check":
        from . import check
        try:
            report = request(state, "check")
        except AdminError as exc:
            if "is it running?" not in str(exc):
                print(f"purser-admin: {exc}", file=sys.stderr)
                return 1
            report = check.offline(state)
        print(json.dumps(report, indent=1) if args.json else "\n".join(check.lines(report)))
        return 1 if report["summary"]["fail"] else 0

    try:
        if args.cmd == "status":
            result = request(state, "status")
        elif args.cmd == "doc" and args.sub == "own":
            result = request(state, "object.assign_owners", owner=args.owner,
                             **({"objects": args.objects} if args.objects else {}))
        elif args.cmd == "doc" and args.sub == "list":
            result = request(state, "object.list")
        elif args.cmd == "mount" and args.sub == "add":
            result = request(state, "mount.add", name=args.name, path=str(Path(args.path).expanduser().resolve()),
                             owner=args.owner)
        elif args.cmd == "mount" and args.sub == "sync":
            result = request(state, "mount.sync", name=args.name)
        elif args.cmd == "mount" and args.sub == "list":
            result = request(state, "mount.list")
        elif args.cmd == "doc":
            result = request(state, "store.create", object=args.object,
                             data=base64.b64encode(args.file.read_bytes()).decode(),
                             **({"name": args.name} if args.name else {}),
                             **({"owner": args.owner} if args.owner else {}))
            result = {"added": args.object, **({"owner": args.owner} if args.owner else {})}
        elif args.cmd == "credential":
            value = getpass.getpass(f"{args.header} value for {args.origin} (not shown): ")
            if not value:
                raise AdminError("no credential given; nothing stored")
            request(state, "http.credential", origin=args.origin, header=args.header, value=value,
                    idempotent=args.idempotent,
                    **({"window": args.window} if args.window is not None else {}))
            result = {"stored": args.origin, "header": args.header, "idempotent": args.idempotent,
                      "window": args.window}
        elif args.cmd == "account":
            change_id = {"idem": args.idem} if getattr(args, "idem", None) is not None else {}
            if args.sub == "list":
                result = request(state, "account.list")
            elif args.sub == "import-mail":
                result = request(state, "account.import-mail", path=str(args.source.expanduser().absolute()),
                                 owner=args.owner, label=args.label, **change_id)
            elif args.sub == "add":
                policy = json.loads(args.policy.read_text()) if args.policy else None
                if args.kind == "mail":
                    if args.config is None:
                        raise AdminError("mail account add requires --config (read by Purser)")
                    result = request(state, "account.add", name=args.name, kind="mail",
                                     path=str(args.config.expanduser().absolute()), policy=policy, budget=args.budget, **change_id)
                else:
                    if not args.origin:
                        raise AdminError("HTTP account add requires --origin")
                    secret = getpass.getpass("Credential value (not shown): ")
                    result = request(state, "account.add", name=args.name, kind="http",
                                     config={"origin": args.origin}, header=args.header,
                                     credential=secret, idempotent=args.idempotent, window=args.window,
                                     policy=policy, budget=args.budget, **change_id)
            elif args.sub == "rotate":
                options = {}
                if args.idempotent is not None:
                    options["idempotent"] = args.idempotent
                if args.window is not None or args.clear_window:
                    options["window"] = None if args.clear_window else args.window
                listed = request(state, "account.list")["accounts"]
                account = next((a for a in listed if a["name"] == args.name), None)
                if account is None:
                    raise AdminError("unknown account")
                if account["kind"] == "mail":
                    secret = {"username": getpass.getpass("SMTP username (not shown): "),
                              "password": getpass.getpass("New SMTP password (not shown): ")}
                else:
                    secret = getpass.getpass("New credential value (not shown): ")
                result = request(state, "account.rotate", name=args.name, credential=secret, **options, **change_id)
            elif args.sub == "adopt":
                result = request(state, "account.adopt", name=args.name, **change_id)
            elif args.sub == "revoke":
                result = request(state, "account.revoke", name=args.name)
            else:
                result = request(state, "account.policy", name=args.name,
                                 policy=json.loads(args.policy.read_text()), budget=args.budget)
        elif args.cmd == "clock":
            return _clock_confirm(state, args.vulns)
        elif args.cmd == "pair":
            result = request(state, "pair.open", peer=args.person)
        elif args.cmd == "person" and args.sub == "add":
            return _person_add(state, args)
        elif args.cmd == "person" and args.sub == "pending":
            result = request(state, "person.pending", person=args.person)
        elif args.cmd == "person" and args.sub == "decline":
            result = request(state, "person.decline", person=args.person, device=args.device)
        elif args.cmd == "person":
            result = request(state, "person.confirm", person=args.person, device=args.device,
                             fingerprint=" ".join(" ".join(args.fingerprint).split()).upper())
        elif args.cmd == "envelope" and args.sub == "show":
            result = request(state, "envelope.show", **({"person": args.person} if args.person else {}))
        elif args.cmd == "envelope":
            pick = lambda verb: {f: getattr(args, f"{verb}_{f}") for f in ("endpoints", "recipients")
                                 if getattr(args, f"{verb}_{f}")}
            result = request(state, "envelope.change", person=args.person, add=pick("add"), remove=pick("remove"))
            print(f"Changed {args.person}'s envelope; the previous service.json is {result['previous']}. "
                  "A root naming something new waits for the person's approval.", file=sys.stderr)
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
        elif args.cmd == "snapshot":
            result = request(state, "snapshot", path=str(args.dir.expanduser().absolute()))
        elif args.cmd == "watch":
            try:
                watch(state, args.start, once=args.once)
            except KeyboardInterrupt:
                pass
            return 0
        elif args.cmd in ("grants", "effects", "approvals", "agents"):
            result = request(state, "view." + args.cmd)
        elif args.cmd == "pane":
            from .pane import serve
            serve(state, args.port, args.vulns)
            return 0
        else:
            result = request(state, "pool", pool=args.name)
    except AdminError as exc:
        print(f"purser-admin: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
