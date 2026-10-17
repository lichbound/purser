"""Delivering mail through a real mail server (SMTP submission with STARTTLS).

The broker composes and checks the message as always; this only hands it
to a mail provider, iCloud for example (smtp.mail.me.com, port 587). The
outcome follows the commit path's rules:

- anything that goes wrong before the message itself is sent (connecting,
  TLS, login, a refused sender or recipient) is `Rejected`: nothing went out;
- that setup runs without the broker's lock (`stage_mail` returns a handoff
  with a `connect` phase), and the final check comes after it;
- the message is sent under the broker's lock, coupled to the final check;
- the server's reply to the message is awaited without the lock. 250 is
  accepted; a refusal is `Rejected`; no reply is `LostAck` (uncertain),
  because the server may have taken it.

Mail has no "did you get message X?" query, so an uncertain send stays
uncertain (query returns None). Plain sends (dispatch.send) aren't mail and
are refused here.

The credential comes from a file the operator writes, readable only by its
owner; the gateway refuses a file anyone else can read.
"""

from __future__ import annotations

import json
import re
import smtplib
import socket
import ssl
from pathlib import Path

from . import mail
from .receiver import LostAck, Rejected

REQUIRED = {"host", "port", "username", "password", "from"}
OPTIONAL = {"ca_file", "demo_to"}


def load_config(path: str | Path) -> dict:
    path = Path(path)
    if path.stat().st_mode & 0o077:
        raise ValueError(f"{path} must be readable only by its owner (chmod 600)")
    cfg = json.loads(path.read_text())
    if not isinstance(cfg, dict) or not REQUIRED <= set(cfg) or set(cfg) - REQUIRED - OPTIONAL:
        raise ValueError(f"mail config needs exactly {sorted(REQUIRED)}, optionally {sorted(OPTIONAL)}")
    if type(cfg["port"]) is not int or not all(isinstance(cfg[k], str) and cfg[k]
                                                 for k in ("host", "username", "password", "from")):
        raise ValueError("mail config has a field of the wrong type")
    cfg["from"] = mail.normalize_address(cfg["from"])
    if "demo_to" in cfg:
        cfg["demo_to"] = mail.normalize_address(cfg["demo_to"])
    return cfg


def _data(raw: bytes) -> bytes:
    """The message as SMTP carries it: CRLF line ends, leading dots doubled, then "."."""
    data = re.sub(rb"\r\n|\r|\n", b"\r\n", raw)
    data = re.sub(rb"(?m)^\.", b"..", data)
    if not data.endswith(b"\r\n"):
        data += b"\r\n"
    return data + b".\r\n"


class SmtpReceiver:
    def __init__(self, cfg: dict, timeout: float = 30.0):
        self.cfg, self.timeout = cfg, timeout
        self.sender = cfg["from"]

    def attach(self, sock) -> None:
        sock.close()  # the lab's test receiver isn't used when real mail is configured

    def deliver(self, recipient: str, body: bytes, idem: str):
        raise Rejected("plain sends aren't delivered by the mail server")

    def query(self, idem: str) -> bool | None:
        return None  # SMTP can't answer "did message X arrive?"

    def deliver_mail(self, recipients: list[str], raw: bytes, idem: str):
        handoff = self.stage_mail(recipients, raw, idem)
        handoff.connect()
        return handoff()

    def stage_mail(self, recipients: list[str], raw: bytes, idem: str) -> "_Submission":
        return _Submission(self, recipients, raw)


class _Submission:
    """One message: `connect` logs in and gets the sender and recipients accepted
    (nothing of the message is sent), then calling it starts DATA and sends it.
    `abort` ends the session; a transaction without DATA delivers nothing."""

    def __init__(self, receiver: SmtpReceiver, recipients: list[str], raw: bytes):
        self.receiver, self.recipients, self.raw = receiver, recipients, raw
        self.server = None

    def abort(self) -> None:
        if self.server is not None:
            _quit(self.server)

    def connect(self) -> None:
        cfg = self.receiver.cfg
        context = ssl.create_default_context(cafile=cfg.get("ca_file"))
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        server = None
        try:
            server = smtplib.SMTP(cfg["host"], cfg["port"], timeout=self.receiver.timeout)
            server.ehlo()
            if not server.has_extn("starttls"):
                raise Rejected("the mail server doesn't offer STARTTLS")
            server.starttls(context=context)
            server.ehlo()
            server.login(cfg["username"], cfg["password"])
            code, reply = server.mail(self.receiver.sender)
            if code != 250:
                raise Rejected(f"sender refused: {code}")
            for r in self.recipients:
                code, reply = server.rcpt(r)
                if code not in (250, 251):
                    raise Rejected(f"recipient refused: {code}")
        except Rejected:
            _close(server)
            raise
        except (smtplib.SMTPException, OSError, ssl.SSLError) as e:
            _close(server)
            raise Rejected(f"{type(e).__name__}: {e}") from None
        self.server = server

    def __call__(self):
        server = self.server
        try:
            code, reply = server.docmd("DATA")
        except (smtplib.SMTPException, OSError) as e:
            _close(server)
            raise Rejected(f"DATA failed: {e}") from None
        if code != 354:
            _close(server)
            raise Rejected(f"DATA refused: {code}")
        try:
            server.send(_data(self.raw))
        except (smtplib.SMTPException, OSError) as e:
            _close(server)
            raise LostAck(f"sending the message failed partway: {e}") from None

        def wait() -> None:
            try:
                code, reply = server.getreply()
            except (smtplib.SMTPException, OSError, socket.timeout) as e:
                raise LostAck(f"no reply after the message: {e}") from None
            finally:
                _quit(server)
            if code != 250:
                raise Rejected(f"message refused: {code}")
        return wait


def _close(server) -> None:
    if server is not None:
        try:
            server.close()
        except OSError:
            pass


def _quit(server) -> None:
    try:
        server.quit()
    except (smtplib.SMTPException, OSError):
        _close(server)
