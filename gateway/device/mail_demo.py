#!/usr/bin/env python3
"""Purser's first real mail. Run in WSL from the gateway folder:

    python3 device/mail_demo.py            (uses ~/.purser/icloud.json)

It starts a gateway that delivers through your mail provider, gives a
sandboxed agent a grant that can mail exactly one of your own addresses,
once, and asks you to type `send` before the agent sends anything. Then it
shows the limits holding: a second mail is over budget, and a mail to
anyone else is out of scope. Neither reaches the mail server.
"""

from __future__ import annotations

import argparse
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from harness.lab import Lab  # noqa: E402
from purser.smtp import load_config  # noqa: E402

SUBJECT = "Purser: first real mail"
BODY = ("Hello from Purser.\n\n"
        "A sandboxed agent sent this through the gateway. Its grant allowed one message, to this\n"
        "address only. The gateway composed and checked the message, then handed it to the mail\n"
        "server; the agent never saw the mail password.\n")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", type=Path, default=Path.home() / ".purser" / "icloud.json")
    args = ap.parse_args()
    cfg = load_config(args.config)  # refuses a file others can read
    to = cfg.get("demo_to", cfg["from"])

    print(f"\nFrom:    {cfg['from']}\nTo:      {to}\nSubject: {SUBJECT}\n")
    if input("Type `send` to let the agent send this ONE real email: ").strip() != "send":
        sys.exit("Nothing sent.")

    lab = Lab(Path(tempfile.mkdtemp(prefix="purser-mail-")), smtp_config=args.config,
              clock="real", http_timeout=30.0)
    try:
        agent = lab.puppet("agent")
        task = lab.issue_root("agent", ops={"send"}, recipients={to}, expires_in=600,
                              pools={"policy:real-mail": 1})
        r = agent.call("mail.send", task, to=[to], subject=SUBJECT, body=BODY, idem="first-mail")
        if not r.get("ok"):
            sys.exit(f"Refused before sending: {r['error']}")
        status = r["result"]["status"]
        print(f"\nThe agent's mail: {status} (decision {r['result']['decision']}).")
        if status == "accepted":
            print("The mail server accepted it. Check the inbox.")
        elif status == "uncertain":
            print("No reply after the message was sent: it may or may not have gone. The budget\n"
                  "stays spent until that's known. Check the inbox (and Sent).")
        else:
            print("The mail server refused it; nothing was sent and the budget was returned.")

        print("\nThe limits, holding:")
        if status in ("accepted", "uncertain"):  # only when the one send is spent: never a real second
            r = agent.call("mail.send", task, to=[to], subject="A second one", body="x", idem="m-2")
            print(f"  a second mail:        {r['error']['reason'] if not r.get('ok') else 'SENT (unexpected!)'}")
        r = agent.call("mail.send", task, to=["someone-else@example.com"], subject="x", body="x",
                       idem="m-3")
        print(f"  mail to someone else: {r['error']['reason'] if not r.get('ok') else 'SENT (unexpected!)'}")
    finally:
        lab.close()


if __name__ == "__main__":
    main()
