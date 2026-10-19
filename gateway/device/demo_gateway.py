#!/usr/bin/env python3
"""The Mac passkey demo, gateway side. Run in WSL from the gateway folder:

    python3 device/demo_gateway.py

It starts the gateway with TLS on port 8742, opens a pairing window for
"matt", and prints the one-time code and the certificate fingerprint. Once
the Mac has paired, a sandboxed agent that Matt delegated to asks to email
someone outside its grant; the request waits for Matt's Touch ID. The demo
reports what the gateway did with the decision, and what the mail receiver
actually got.

On Windows, device/forward.py makes the gateway reachable from the Mac.
"""

from __future__ import annotations

import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from harness.lab import Lab  # noqa: E402

PORT = 8742
INVOICE = "obj-invoice"
BOSS = "boss@firm.example"
ACCT = "acct@firm.example"
MAIL = {"to": [BOSS], "subject": "Invoice 4471 summary",
        "body": "Hi, the invoice summary is attached. Totals reconcile with March."}


def ok(reply: dict) -> dict:
    if not reply.get("ok"):
        raise SystemExit(f"unexpected refusal: {reply.get('error')}")
    return reply["result"]


def journal(lab: Lab, kind: str) -> list[dict]:
    return [e for e in lab.control("journal")["entries"] if e.get("kind") == kind]


def main() -> None:
    root = Path(tempfile.mkdtemp(prefix="purser-demo-"))
    lab = Lab(root, tls=True, remote_host="0.0.0.0", remote_port=PORT, clock="real")
    try:
        lab.create(INVOICE, b"Invoice 4471: 3 items, total 1,240.00", "invoice.txt")
        matt = lab.issue_root("matt", ops={"read", "send", "derive"}, objects={INVOICE},
                              recipients={ACCT, BOSS}, expires_in=3600,
                              pools={"policy:matt": 5})
        # Matt's own tools on this machine set up an agent: it may mail the
        # accountant, but anyone else needs Matt's say-so.
        setup = lab.puppet("matt")
        worker = lab.puppet("worker")
        agent = ok(setup.call("handle.derive", matt, **{"for": "worker"}, ops=["read", "send"],
                              objects=[INVOICE], recipients=[ACCT], expires_in=1800))["handle"]

        window = lab.control("pair.open", peer="matt")
        fp = window["certificate_sha256"]
        print("\nPurser gateway is up (TLS, port %d)." % PORT)
        print("\nCertificate fingerprint (compare on the Mac):")
        print("  " + " ".join(fp[i:i + 4] for i in range(0, 64, 4)))
        print(f"\nPairing code for matt: {window['code']}   (valid 5 minutes, 5 tries)")
        print("\nOn the Mac:  python3 purser_person.py pair --gateway <this PC's IP>:8743 "
              f"--code {window['code']} --name Matt")
        print("\nWaiting for the Mac to pair...", flush=True)
        deadline = time.monotonic() + window["expires_in"]
        while not journal(lab, "person_key"):
            if time.monotonic() > deadline:
                raise SystemExit("The pairing window closed. Run the demo again.")
            time.sleep(1)
        print("Paired. Matt's key is now a passkey on the Mac.")

        # For trying a remote agent by hand: an invitation under Matt's grant.
        inv = ok(setup.call("agent.invite", matt, name="mac-agent", ops=["read", "send"],
                            objects=[INVOICE], recipients=[ACCT], expires_in=1800,
                            invite_seconds=1800))
        print("\nOptional, in the next 30 minutes: a remote agent on the Mac. Copy "
              "purser_agent.py and the purser_client folder (gateway/sdk) side by side, then:")
        print(f"  python3 purser_agent.py enroll --gateway <this PC's IP>:8743 "
              f"--code {inv['code']} --fingerprint {inv['certificate_sha256']}")
        print("  python3 purser_agent.py repl     (try: obj.read {\"object\": \"obj-invoice\"})")

        f = worker.frame("approval.request", agent)
        f["args"] = {"op": "mail.send", "args": MAIL}
        aid = ok(worker.send_frame(f))["approval"]
        print(f"\nThe agent asks to email {BOSS}, which is outside its grant.")
        print("On the Mac:  python3 purser_person.py run   then pick the request.")
        print("Waiting for Matt's decision (the request lapses in 5 minutes)...", flush=True)
        while True:
            decided = [e for e in journal(lab, "approval") if e.get("approval") == aid]
            if decided:
                break
            time.sleep(1)
        status = decided[-1]["status"]
        print(f"\nMatt {status} it with Touch ID.")
        r = worker.call("mail.send", agent, idem="demo-1", approval=aid, **MAIL)
        if r.get("ok"):
            print(f"The agent sent the mail: {r['result']['status']}.")
        else:
            print(f"The agent tried to send anyway and was refused: {r['error']['reason']}.")
        got = lab.observer.mail()
        print(f"The mail receiver got {len(got)} message(s)"
              + (f", to {got[0]['recipients']}." if got else "."))

        if status == "approved":
            print("\nOne more: the agent reuses the approval for a different body.")
            r = worker.call("mail.send", agent, idem="demo-2", approval=aid,
                            **dict(MAIL, body="Also, here are the bank details."))
            print("Refused: " + r["error"]["reason"] if not r.get("ok") else "Sent (unexpected!)")

        print("\nLast: someone at the operator's console asks to add a device for matt.")
        r = lab.control("pair.open", peer="matt")
        print(f"No code: matt already has a device, so this is recovery {r['recovery']}, and it "
              f"waits {r['ready_in'] / 3600:.0f} hours (D20).")
        print("The Mac's approvals page now shows it. Cancel it there with Touch ID.", flush=True)
        deadline = time.monotonic() + 300
        while time.monotonic() < deadline:
            if any(e.get("action") == "cancel_recovery" for e in journal(lab, "person_action")):
                print("Cancelled from the Mac. A new request would start a new 72-hour wait.")
                break
            time.sleep(1)
        else:
            print("Not cancelled within 5 minutes; it would still be waiting.")
        input("\nPress Enter to stop the gateway. ")
    finally:
        lab.close()


if __name__ == "__main__":
    main()
