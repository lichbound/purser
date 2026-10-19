#!/usr/bin/env python3
"""An expense filer: one agent, no orchestrator, built only on purser_client (D27).

    python3 expense_filer.py --identity filer.json --run RUN --receipt OBJECT \\
        --api https://expenses.example --notify boss@firm.example

    python3 expense_filer.py ... --api https://api.stripe.com --stripe-customer cus_...

It reads a receipt document, files it with an expense API through the
gateway's HTTP tool, and mails a short summary: directly to a recipient its
grant allows, or, for anyone else, after the delegating person approves. To file, it first derives a
narrower handle for itself: HTTP only, to the one endpoint, briefly.

With `--stripe-customer`, the filing is a Stripe invoice item for that
customer (in test mode, with a test key the gateway holds): form-encoded,
the amount in cents. Stripe honors the gateway's Idempotency-Key for 24
hours, so the operator stores its credential with `--idempotent --window
86400` (D29). Otherwise it posts JSON to `/v1/expenses`.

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
from decimal import Decimal
from pathlib import Path
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from purser_client import Client, Identity, PurserError, ReplyLost, stable_id  # noqa: E402

ENDPOINT = "/v1/expenses"
STRIPE_ENDPOINT = "/v1/invoiceitems"


def say(step: str, **fields) -> None:
    print(json.dumps({"step": step, **fields}), flush=True)


def amount_in(text: str) -> str:
    match = re.search(r"(\d+(?:\.\d{1,2})?)\s*(EUR|USD|GBP)", text)
    if match is None:
        raise ValueError("no amount on the receipt")
    return f"{match.group(1)} {match.group(2)}"


def filing_request(args, receipt, amount: str) -> tuple[str, dict, bytes]:
    """The filing: a Stripe invoice item, or JSON to the expense API."""
    if args.stripe_customer:
        value, currency = amount.split()
        form = {"customer": args.stripe_customer, "amount": int(Decimal(value) * 100),
                "currency": currency.lower(),
                "description": f"Expense: {args.receipt} (version {receipt.version})"}
        return (STRIPE_ENDPOINT, {"content-type": "application/x-www-form-urlencoded"},
                urlencode(form).encode())
    body = json.dumps({"receipt": args.receipt, "version": receipt.version, "amount": amount})
    return ENDPOINT, {"content-type": "application/json"}, body.encode()


def filed_id(filed) -> str | None:
    try:
        return json.loads(filed.response.body).get("id")
    except (ValueError, AttributeError):
        return None


def file_expense(client: Client, args, ids) -> int:
    receipt = client.read(args.receipt)
    amount = amount_in(receipt.data.decode("utf-8", "replace"))
    say("read", object=args.receipt, version=receipt.version, amount=amount)

    endpoint, headers, body = filing_request(args, receipt, amount)
    # A narrower handle for filing alone: HTTP, one endpoint, five minutes.
    filing = client.derive(for_peer=client.peer, ops={"http"}, expires_in=300,
                           endpoints=[f"POST {args.api}{endpoint}"], idem=ids("derive"))
    say("derived", ops=["http"], endpoint=f"POST {endpoint}")

    filed = client.http("POST", args.api + endpoint, idem=ids("file"), handle=filing,
                        headers=headers, body=body)
    say("filed", status=filed.status, decision=filed.decision,
        service=filed.response.service if filed.response else None,
        **({"id": filed_id(filed)} if filed.succeeded else {}))
    if filed.uncertain:
        return 3  # held: rerun later; the same ID never files twice
    if not filed.succeeded:
        return 4

    summary = {"to": [args.notify], "subject": f"Expense filed: {amount}",
               "body": f"Filed {args.receipt} (version {receipt.version}) for {amount}."}
    allowed = [r.lower() for r in client.describe().get("recipients", [])]
    if args.notify.lower() in allowed:  # inside the grant: no one needs to approve it
        mailed = client.mail(**summary, idem=ids("mail"))
        say("mailed", status=mailed.status, decision=mailed.decision)
        return 0 if mailed.accepted else 3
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
    ap.add_argument("--stripe-customer", help="file as a Stripe invoice item for this customer")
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
