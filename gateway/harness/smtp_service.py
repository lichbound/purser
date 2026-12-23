"""A small mail server for testing real-mail delivery, and its record of what arrived.

It speaks enough SMTP submission for Python's smtplib: EHLO, STARTTLS
(required before login), AUTH PLAIN, MAIL, RCPT, DATA, QUIT. `messages`
is every message it accepted, with the envelope it came with, so a test
checks what the gateway really submitted. `mode` makes it misbehave:

    accept        normal
    refuse_rcpt   550 for every recipient (nothing is sent)
    refuse_start  451 to DATA itself (nothing of the message is sent)
    drop_upload   close partway through the message (uncertain)
    refuse_data   554 after the message (a definite refusal)
    drop_reply    take the message, then close without replying (uncertain)
    lose          close without replying, and keep nothing (uncertain; never arrived)
    no_starttls   offer no encryption, and accept a login in the clear
                  (`cleartext_logins` counts any that happen)
"""

from __future__ import annotations

import base64
import socket
import ssl
import threading
import time


class SmtpService:
    def __init__(self, cert: str, key: str, username="user@example.test", password="test-pass"):
        self.username, self.password = username, password
        self.mode = "accept"
        self.cleartext_logins = 0
        self.reply_delay = 0.0  # seconds before each reply line: a slow server
        self.trickle_final = 0.0  # seconds per byte of the reply to the message
        self.data_delay = 0.0  # seconds before the 354 answering DATA
        self.read_delay = 0.0  # seconds after the 354 before reading any of the message
        self.messages: list[dict] = []
        # What arrived of messages whose connection closed before the final ".". A mail
        # server must drop these (RFC 5321 section 4.1.1.10), so they aren't in `messages`.
        self.aborted: list[bytes] = []
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(cert, key)
        self.server = socket.socket()
        self.server.bind(("127.0.0.1", 0))
        self.server.listen()
        self.port = self.server.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def close(self):
        self.server.close()

    def _accept(self):
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self._session, args=(conn,), daemon=True).start()

    def _session(self, conn):
        stream = conn.makefile("rb")

        def say(line):
            time.sleep(self.reply_delay)
            conn.sendall(line.encode() + b"\r\n")

        tls, authed, sender, rcpts = False, False, None, []
        try:
            say("220 test mail server")
            while True:
                line = stream.readline()
                if not line:
                    return
                cmd = line.decode().rstrip("\r\n")
                verb = cmd.split(" ", 1)[0].upper()
                if verb in ("EHLO", "HELO"):
                    extras = ["250-AUTH PLAIN"] if tls else ["250-STARTTLS"]
                    if self.mode == "no_starttls":
                        extras = ["250-AUTH PLAIN"]
                    for x in ["250-test", *extras]:
                        say(x)
                    say("250 SIZE 10000000")
                elif verb == "STARTTLS" and not tls:
                    say("220 go ahead")
                    conn = self.context.wrap_socket(conn, server_side=True)
                    stream = conn.makefile("rb")
                    tls = True
                elif verb == "AUTH":
                    parts = cmd.split(" ")
                    if not tls and self.mode == "no_starttls":
                        self.cleartext_logins += 1
                        tls = True  # this mode lets it through, so a test can see it happened
                    if not tls or len(parts) != 3 or parts[1].upper() != "PLAIN":
                        say("530 STARTTLS and AUTH PLAIN required")
                        continue
                    _, user, pw = base64.b64decode(parts[2]).split(b"\0")
                    if (user.decode(), pw.decode()) == (self.username, self.password):
                        authed = True
                        say("235 ok")
                    else:
                        say("535 bad credentials")
                elif verb == "MAIL":
                    if not authed:
                        say("530 authenticate first")
                        continue
                    sender, rcpts = cmd.split(":", 1)[1].strip().strip("<>").split()[0].strip("<>"), []
                    say("250 ok")
                elif verb == "RCPT":
                    if self.mode == "refuse_rcpt":
                        say("550 no such user")
                        continue
                    rcpts.append(cmd.split(":", 1)[1].strip().strip("<>"))
                    say("250 ok")
                elif verb == "DATA":
                    time.sleep(self.data_delay)
                    if self.mode == "refuse_start":
                        say("451 not now")
                        continue
                    say("354 end with .")
                    if self.mode == "drop_upload":
                        stream.readline()
                        return
                    time.sleep(self.read_delay)
                    body = []
                    try:
                        while (data := stream.readline()) not in (b".\r\n", b""):
                            body.append(data[1:] if data.startswith(b"..") else data)
                    except OSError:  # reset, or TLS cut off without a goodbye
                        data = b""
                    raw = b"".join(body)
                    if not data:
                        self.aborted.append(raw)
                        return
                    if self.mode == "lose":
                        conn.close()
                        return
                    if self.mode == "drop_reply":
                        self.messages.append({"from": sender, "to": rcpts, "raw": raw})
                        conn.close()
                        return
                    if self.mode == "refuse_data":
                        say("554 message refused")
                        continue
                    self.messages.append({"from": sender, "to": rcpts, "raw": raw})
                    if self.trickle_final:
                        for byte in b"250 queued\r\n":
                            time.sleep(self.trickle_final)
                            conn.sendall(bytes([byte]))
                        continue
                    say("250 queued")
                elif verb == "QUIT":
                    say("221 bye")
                    return
                else:
                    say("250 ok")
        except (OSError, ValueError):
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass
