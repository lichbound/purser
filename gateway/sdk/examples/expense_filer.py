#!/usr/bin/env python3
"""An expense filer: one agent, no orchestrator, built only on purser_client (D27).

    python3 expense_filer.py --identity filer.json --run RUN --receipt OBJECT \\
        --api https://expenses.example --notify boss@firm.example

It reads a receipt document, files it with an expense API through the
gateway's HTTP tool, and asks the delegating person to approve a short
summary mail to someone outside its grant. To file, it first derives a
narrower handle for itself: HTTP only, to the one endpoint, briefly.

Every effect has a stable operation ID made from the run's name, so after a
crash the same command picks up where it stopped. A repeated step returns
its first result, and nothing is filed or mailed twice. It prints one JSON
line per step. Exit codes: 0 done, 2 refused, 3 held (an effect is
uncertain, or the person hasn't decided yet), 4 the service refused.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from purser_client import Client, Identity, PurserError, ReplyLost, stable_id  # noqa: E402

ENDPOINT = "/v1/expenses"


def say(step: str, **fields) -> None:
    print(json.dumps({"step": step, **fields}), flush=True)


def amount_in(text: str) -> str:
    match = re.search(r"(\d+(?:\.\d{1,2})?)\s*(EUR|USD|GBP)", text)
    if match is None:
        raise ValueError("no amount on the receipt")
    return f"{match.group(1)} {match.group(2)}"


def file_expense(client: Client, args, ids) -> int:
    receipt = client.read(args.receipt)
    amount = amount_in(receipt.data.decode("utf-8", "replace"))
    say("read", object=args.receipt, version=receipt.version, amount=amount)

    # A narrower handle for filing alone: HTTP, one endpoint, five minutes.
    filing = client.derive(for_peer=client.peer, ops={"http"}, expires_in=300,
                           endpoints=[f"POST {args.api}{ENDPOINT}"], idem=ids("derive"))
    say("derived", ops=["http"], endpoint=f"POST {ENDPOINT}")

    body = json.dumps({"receipt": args.receipt, "version": receipt.version,
                       "amount": amount}).encode()
    filed = client.http("POST", args.api + ENDPOINT, idem=ids("file"), handle=filing,
                        headers={"content-type": "application/json"}, body=body)
    say("filed", status=filed.status, decision=filed.decision,
        service=filed.response.service if filed.response else None)
    if filed.uncertain:
        return 3  # held: rerun later; the same ID never files twice
    if not filed.succeeded:
        return 4

    summary = {"to": [args.notify], "subject": f"Expense filed: {amount}",
               "body": f"Filed {args.receipt} (version {receipt.version}) for {amount}."}
    asked = client.request_approval("mail.send", summary, idem=ids("approval"))
    decided = client.wait_for_approval(asked["approval"], timeout=args.approval_wait)
    say("approval", approval=asked["approval"], status=decided)
    if decided not in ("approved", "used"):
        return 3 if decided == "pending" else 2
    mailed = client.mail(**summary, approval=asked["approval"], idem=ids("mail"))
    say("mailed", status=mailed.status, decision=mailed.decision)
    return 0 if mailed.accepted else 3


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--identity", type=Path, required=True)
    ap.add_argument("--run", required=True, help="this filing's name; the same name resumes it")
    ap.add_argument("--receipt", required=True, help="the receipt's object ID")
    ap.add_argument("--api", required=True, help="the expense API's origin")
    ap.add_argument("--notify", required=True, help="who gets the summary (needs approval)")
    ap.add_argument("--approval-wait", type=float, default=300.0)
    ap.add_argument("--vulnerable", default="", help=argparse.SUPPRESS)  # SDK controls, tests only
    args = ap.parse_args()
    vulns = tuple(v for v in args.vulnerable.split(",") if v)

    def ids(step: str) -> str:
        return stable_id("expense", args.run, step, vulnerabilities=vulns)

    with Client.remote(Identity.load(args.identity), vulnerabilities=vulns) as client:
        try:
            return file_expense(client, args, ids)
        except ReplyLost as exc:
            say("reply_lost", op=exc.op, idem=exc.idem)
            return 3  # rerun: every step repeats with the same ID
        except PurserError as exc:
            say("refused", code=exc.code, reason=exc.reason)
            return 2


if __name__ == "__main__":
    sys.exit(main())
