"""A small IMAP server over TLS for testing mail evidence (D26), backed by the test mail server.

The mailbox holds every message the mail server accepted for `owner` (the
gateway's evidence copy lands there), plus anything a test `inject`s, such
as a forged copy. It speaks enough IMAP4rev1 for Python's imaplib:
CAPABILITY, LOGIN, SELECT/EXAMINE, UID SEARCH HEADER, UID FETCH BODY.PEEK[],
LOGOUT. `searches` records every Message-ID asked about, `opened` how the
folder was opened. `mode`:

    accept   normal
    down     close every connection at once (no answer)
    hide     answer every search with nothing (the copy hasn't arrived yet)
"""

from __future__ import annotations

import re
import socket
import ssl
import threading


class ImapService:
    def __init__(self, smtp, cert: str, key: str, owner: str):
        self.smtp, self.owner = smtp, owner
        self.mode = "accept"
        self.injected: list[bytes] = []
        self.searches: list[str] = []
        self.opened: list[str] = []
        self.logins = 0  # LOGIN attempts: a password sent, right or wrong  # SELECT (read-write) or EXAMINE (read-only), per session
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(cert, key)
        self.server = socket.socket()
        self.server.bind(("127.0.0.1", 0))
        self.server.listen()
        self.port = self.server.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def close(self):
        self.server.close()

    def inject(self, raw: bytes) -> None:
        self.injected.append(raw)

    def mailbox(self) -> list[bytes]:
        delivered = [m["raw"] for m in list(self.smtp.messages) if self.owner in m["to"]]
        return delivered + list(self.injected)

    def _accept(self):
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self._session, args=(conn,), daemon=True).start()

    def _session(self, raw_conn):
        if self.mode == "down":
            raw_conn.close()
            return
        try:
            conn = self.context.wrap_socket(raw_conn, server_side=True)
        except (OSError, ssl.SSLError):
            raw_conn.close()
            return
        stream = conn.makefile("rb")

        def say(data: bytes | str):
            conn.sendall(data if isinstance(data, bytes) else data.encode() + b"\r\n")

        authed, selected = False, None
        try:
            say("* OK test imap server ready")
            while True:
                line = stream.readline()
                if not line:
                    return
                parts = line.decode().rstrip("\r\n").split(" ", 2)
                tag, verb = parts[0], parts[1].upper() if len(parts) > 1 else ""
                rest = parts[2] if len(parts) > 2 else ""
                if verb == "CAPABILITY":
                    say("* CAPABILITY IMAP4rev1 AUTH=PLAIN")
                    say(f"{tag} OK done")
                elif verb == "LOGIN":
                    self.logins += 1
                    user, password = [p.strip('"') for p in rest.split(" ", 1)]
                    authed = (user, password) == (self.smtp.username, self.smtp.password)
                    say(f"{tag} OK logged in" if authed else f"{tag} NO bad credentials")
                elif verb in ("SELECT", "EXAMINE") and authed:
                    self.opened.append(verb)
                    selected = self.mailbox()
                    say(f"* {len(selected)} EXISTS")
                    say(f"{tag} OK [READ-ONLY] selected")
                elif verb == "UID" and selected is not None:
                    self._uid(tag, rest, selected, say)
                elif verb == "LOGOUT":
                    say("* BYE")
                    say(f"{tag} OK bye")
                    return
                else:
                    say(f"{tag} BAD unsupported")
        except (OSError, ValueError, IndexError):
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _uid(self, tag, rest, selected, say):
        command, _, args = rest.partition(" ")
        if command.upper() == "SEARCH":
            m = re.fullmatch(r'HEADER Message-ID "(.*)"', args, re.IGNORECASE)
            if m is None:
                say(f"{tag} BAD search")
                return
            wanted = m.group(1)
            self.searches.append(wanted)
            hits = [] if self.mode == "hide" else [
                str(i + 1) for i, raw in enumerate(selected)
                if re.search(rb"(?im)^message-id:\s*" + re.escape(wanted.encode()) + rb"\s*$", raw)]
            say("* SEARCH" + "".join(" " + h for h in hits))
            say(f"{tag} OK search done")
        elif command.upper() == "FETCH":
            uid, _, _ = args.partition(" ")
            raw = selected[int(uid) - 1]
            say(f"* {uid} FETCH (UID {uid} BODY[] {{{len(raw)}}}".encode() + b"\r\n" + raw + b")\r\n")
            say(f"{tag} OK fetch done")
        else:
            say(f"{tag} BAD uid")
