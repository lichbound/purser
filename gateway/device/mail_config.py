#!/usr/bin/env python3
"""Write the gateway's mail-server config, readable only by you. Run in WSL:

    python3 device/mail_config.py

It asks for your iCloud sign-in name, an app-specific password (typed
without echo), the address to send from (your custom-domain address), and
the demo's recipient (one of your own inboxes). It writes ~/.purser/icloud.json
with mode 600. Nothing is printed back, and nothing leaves this machine.

It also turns on delivery evidence (D26): each message gets a Bcc to your
sending address, and if a reply is lost the gateway looks for that copy in
your iCloud inbox over IMAP (imap.mail.me.com, port 993), with the same
app-specific password. You'll see those copies in your inbox; a Mail rule
can file them.

Create the app-specific password at appleid.apple.com, under Sign-In and
Security, App-Specific Passwords. Revoke it there whenever you like.
"""

from __future__ import annotations

import getpass
import json
import os
import sys
from pathlib import Path

PATH = Path.home() / ".purser" / "icloud.json"


def main() -> None:
    if PATH.exists() and input(f"{PATH} exists. Replace it? (yes/no) ").strip() != "yes":
        sys.exit("Left as it was.")
    print("iCloud's mail server: smtp.mail.me.com, port 587, STARTTLS; evidence over IMAP, port 993.")
    username = input("iCloud sign-in name (usually your full @icloud.com address): ").strip()
    password = getpass.getpass("App-specific password (not shown): ").strip()
    sender = input("Send from (your custom-domain address, set up in iCloud Mail): ").strip()
    to = input("Demo recipient (one of your own inboxes): ").strip()
    if not all((username, password, sender, to)):
        sys.exit("Every field is needed. Nothing written.")
    PATH.parent.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"host": "smtp.mail.me.com", "port": 587, "username": username,
                   "password": password, "from": sender, "demo_to": to,
                   "imap_host": "imap.mail.me.com", "imap_port": 993}, f, indent=1)
    os.chmod(PATH, 0o600)
    print(f"Written to {PATH} (mode 600).")


if __name__ == "__main__":
    main()
