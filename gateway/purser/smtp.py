"""Delivering mail through a real mail server (SMTP submission with STARTTLS).

The broker composes and checks the message as always; this only hands it
to a mail provider, iCloud for example (smtp.mail.me.com, port 587). The
outcome follows the commit path's rules:

- anything that goes wrong before the message itself is sent (connecting,
  TLS, login, a refused sender or recipient) is `Rejected`: nothing went out;
- that setup runs without the broker's lock (`stage_mail` returns a handoff
  with a `connect` phase), and the final check comes after it;
- then `upload` sends everything but the message's closing ".", also without
  the lock: a server slow to answer DATA, or to read a large attachment, holds
  up only this message. A message without its "." is never delivered (RFC 5321
  section 4.1.1.10), so the final check is repeated after it, and only then is
  the "." sent, under the broker's lock;
- the server's reply to the message is awaited without the lock. 250 is
  accepted; a refusal is `Rejected`; no reply is `LostAck` (uncertain),
  because the server may have taken it.

SMTP has no "did you get message X?" query. With IMAP configured (D26), the
gateway Bccs one copy to the sending account itself, and `find_mail` looks
for it there by Message-ID, so an uncertain send can be settled by the
provider's own evidence. Not finding it is never evidence of anything: the
send stays uncertain. The server's reply to the message is the receipt.
Plain sends (dispatch.send) aren't mail and are refused here.

The credential comes from a file the operator writes, readable only by its
owner; the gateway refuses a file anyone else can read.
"""

from __future__ import annotations

import imaplib
import json
import re
import smtplib
import socket
import ssl
from pathlib import Path

from . import mail, http_tool
from .deadline import Deadline
from .receiver import LostAck, Rejected
from .locker import Locked

REQUIRED = {"host", "port", "username", "password", "from"}
OPTIONAL = {"ca_file", "demo_to", "imap_host", "imap_port", "imap_folder"}
RECEIPT_LIMIT = 500  # characters of the server's reply kept as the receipt
_MESSAGE_ID = re.compile(r"<[A-Za-z0-9._-]+@[A-Za-z0-9.-]+>")


def load_config(path: str | Path) -> dict:
    path = Path(path)
    if path.stat().st_mode & 0o077:
        raise ValueError(f"{path} must be readable only by its owner (chmod 600)")
    cfg = json.loads(path.read_text())
    return validate_config(cfg)


def validate_config(cfg: dict) -> dict:
    """The same strict configuration grammar for file import and person input."""
    if not isinstance(cfg, dict) or not REQUIRED <= set(cfg) or set(cfg) - REQUIRED - OPTIONAL:
        raise ValueError(f"mail config needs exactly {sorted(REQUIRED)}, optionally {sorted(OPTIONAL)}")
    cfg = dict(cfg)
    if type(cfg["port"]) is not int or not all(isinstance(cfg[k], str) and cfg[k]
                                                 for k in ("host", "username", "password", "from")):
        raise ValueError("mail config has a field of the wrong type")
    if ({"imap_port", "imap_folder"} & set(cfg)) and "imap_host" not in cfg:
        raise ValueError("imap_port and imap_folder need imap_host")
    if "imap_host" in cfg:
        cfg.setdefault("imap_port", 993)
        cfg.setdefault("imap_folder", "INBOX")
        if (type(cfg["imap_port"]) is not int or not isinstance(cfg["imap_host"], str)
                or not cfg["imap_host"] or not isinstance(cfg["imap_folder"], str)
                or not re.fullmatch(r"[A-Za-z0-9 ._/-]{1,100}", cfg["imap_folder"])):
            raise ValueError("mail config has an IMAP field of the wrong type")
    cfg["from"] = mail.normalize_address(cfg["from"])
    if "demo_to" in cfg:
        cfg["demo_to"] = mail.normalize_address(cfg["demo_to"])
    return cfg


END = b".\r\n"  # ends a message, and so submits it


def _data(raw: bytes) -> bytes:
    """The message as SMTP carries it: CRLF line ends, leading dots doubled, then "."."""
    data = re.sub(rb"\r\n|\r|\n", b"\r\n", raw)
    data = re.sub(rb"(?m)^\.", b"..", data)
    if not data.endswith(b"\r\n"):
        data += b"\r\n"
    return data + END


DEFAULT_TIMEOUT = 30.0
MAIL_EFFECT_SECONDS = 2 * DEFAULT_TIMEOUT  # setup, then the message: each within the timeout


class SmtpReceiver:
    """Setting up (connect, TLS, login, sender, recipients) must finish within
    `timeout`, and sending the message and getting its reply within another."""

    def __init__(self, cfg: dict, timeout: float = DEFAULT_TIMEOUT, deadlines: bool = True):
        self._cfg, self.timeout, self.deadlines = dict(cfg), timeout, deadlines
        self.locker, self.credential_ref = None, None
        self.sender = cfg["from"]
        self.ignored = []  # parts of the file the stored account overrides (step 40)

    def protect(self, locker, ref, *, upgrade=False):
        self.auth_schema = getattr(self, "auth_schema", 2)
        if "password" in self._cfg:
            auth = {"username": self._cfg.pop("username"), "password": self._cfg.pop("password")}
            self.auth_schema = 1 if upgrade else 2
            try:
                if locker.metadata(ref) is None:
                    locker.rotate(ref, auth)
                    self.auth_schema = 2
                elif upgrade:
                    old = locker.read(ref)
                    if isinstance(old, str):  # Step 34 encrypted only the password.
                        locker.rotate(ref, {**auth, "password": old})
                        if old != auth["password"]:
                            self.ignored = ["credential"]
                    self.auth_schema = 2
                elif locker.read(ref) != auth:
                    # The stored version stays authoritative: rotation is an
                    # audited `account rotate`, not an edit to a startup file.
                    self.ignored = ["credential"]
            except Locked as exc:
                # Keep a revoked/locked credential that way; no plaintext fallback.
                if exc.reason == "credential_revoked":
                    self.ignored = ["retired"]
        self.locker, self.credential_ref = locker, ref

    @property
    def cfg(self):
        if not self.locker:
            return self._cfg
        auth = self.locker.read(self.credential_ref)
        return {**self._cfg, **(auth if isinstance(auth, dict) else {"password": auth})}

    @property
    def effect_seconds(self) -> float:
        return 2 * self.timeout

    def attach(self, sock) -> None:
        sock.close()  # the lab's test receiver isn't used when real mail is configured

    def deliver(self, recipient: str, body: bytes, idem: str):
        raise Rejected("plain sends aren't delivered by the mail server")

    def query(self, idem: str) -> bool | None:
        return None  # SMTP can't answer "did message X arrive?"; see find_mail

    @property
    def evidence_address(self) -> str | None:
        """Where the evidence copy goes: the sending account itself, if IMAP is configured."""
        return self._cfg["from"] if "imap_host" in self._cfg else None

    def find_mail(self, message_id: str) -> list[bytes] | None:
        """Every message in the evidence folder with this Message-ID header.

        None if the lookup itself failed (no answer); an empty list if the
        mailbox answered and has none. Neither is evidence the send failed.
        Read-only: the folder is examined, nothing is marked or moved.
        """
        if self.evidence_address is None or not _MESSAGE_ID.fullmatch(message_id):
            return None
        cfg = self.cfg
        context = ssl.create_default_context(cafile=cfg.get("ca_file"))
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        guard: list = []
        deadline = Deadline(self.timeout, lambda: guard[0] if guard else None, active=self.deadlines)
        imap = None
        try:
            imap = imaplib.IMAP4_SSL(cfg["imap_host"], cfg["imap_port"], ssl_context=context,
                                     timeout=self.timeout)
            guard.append(imap.sock)
            imap.login(cfg["username"], cfg["password"])
            code, _ = imap.select(f'"{cfg["imap_folder"]}"', readonly=True)
            if code != "OK":
                return None
            code, data = imap.uid("SEARCH", "HEADER", "Message-ID", f'"{message_id}"')
            if code != "OK":
                return None
            found = []
            for uid in (data[0] or b"").split():
                code, parts = imap.uid("FETCH", uid.decode(), "(BODY.PEEK[])")
                if code != "OK":
                    return None
                found += [part[1] for part in parts if isinstance(part, tuple)]
            if deadline.fired:
                return None
            return found
        except (imaplib.IMAP4.error, OSError, ssl.SSLError, ValueError):
            return None
        finally:
            deadline.cancel()
            if imap is not None:
                try:
                    imap.logout()
                except (imaplib.IMAP4.error, OSError):
                    pass

    def deliver_mail(self, recipients: list[str], raw: bytes, idem: str):
        handoff = self.stage_mail(recipients, raw, idem)
        handoff.connect()
        handoff.upload()
        return handoff()

    def stage_mail(self, recipients: list[str], raw: bytes, idem: str) -> "_Submission":
        return _Submission(self, recipients, raw)


class _SMTP(smtplib.SMTP):
    """smtplib, reporting its socket as soon as it exists (before the greeting is read)."""

    on_socket = None

    def _get_socket(self, host, port, timeout):
        sock = super()._get_socket(host, port, timeout)
        if self.on_socket is not None:
            self.on_socket(sock)
        return sock


class _Submission:
    """One message: `connect` logs in and gets the sender and recipients accepted
    (nothing of the message is sent); `upload` starts DATA and sends all of the
    message but its closing "."; calling it sends that, which submits it.
    `abort` ends the session. Without the ".", the server delivers nothing.

    There are two deadlines: one for `connect`, one from `upload` to the
    reply. At either, the connection is shut (through a duplicate of the
    socket, which STARTTLS doesn't replace), so a server answering a byte at
    a time can't stretch it.
    """

    def __init__(self, receiver: SmtpReceiver, recipients: list[str], raw: bytes):
        self.receiver, self.recipients, self.raw = receiver, recipients, raw
        self.server = None
        self.guard = None  # the duplicate socket the deadlines shut
        self.deadline = None  # from the start of the upload to the server's reply

    def _deadline(self) -> Deadline:
        return Deadline(self.receiver.timeout, lambda: self.guard, active=self.receiver.deadlines)

    def _end(self) -> None:
        if self.guard is not None:
            self.guard.close()
            self.guard = None

    def abort(self) -> None:
        if self.deadline is not None:  # inside DATA: a QUIT would be read as the message
            self.deadline.cancel()
            _close(self.server)
        elif self.server is not None:
            _quit(self.server)
        self._end()

    def connect(self) -> None:
        cfg = self.receiver.cfg
        context = ssl.create_default_context(cafile=cfg.get("ca_file"))
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        server = None
        deadline = self._deadline()

        def keep(sock):
            self.guard = sock.dup()

        try:
            server = _SMTP(timeout=self.receiver.timeout)
            server._host = cfg["host"]  # STARTTLS checks the certificate against it
            server.on_socket = keep
            server.connect(cfg["host"], cfg["port"])
            server.ehlo()
            if not server.has_extn("starttls"):
                raise Rejected("the mail server doesn't offer STARTTLS")
            server.starttls(context=context)
            server.ehlo()
            server.login(cfg["username"], cfg["password"])
            self.sent_auth = (cfg["username"], cfg["password"])  # This version only, for reply redaction.
            code, reply = server.mail(self.receiver.sender)
            if code != 250:
                raise Rejected(f"sender refused: {code}")
            for r in self.recipients:
                code, reply = server.rcpt(r)
                if code not in (250, 251):
                    raise Rejected(f"recipient refused: {code}")
        except Rejected:
            _close(server)
            self._end()
            raise
        except (smtplib.SMTPException, OSError, ssl.SSLError) as e:
            _close(server)
            self._end()
            raise Rejected(f"{type(e).__name__}: {e}") from None
        finally:
            deadline.cancel()
        self.server = server

    def _fail(self, error):
        self.abort()
        raise error

    def upload(self) -> None:
        self.deadline = self._deadline()
        try:
            code, reply = self.server.docmd("DATA")
        except (smtplib.SMTPException, OSError) as e:
            self._fail(Rejected(f"DATA failed: {e}"))
        if code != 354:
            self._fail(Rejected(f"DATA refused: {code}"))
        try:
            self.server.send(_data(self.raw)[:-len(END)])
        except (smtplib.SMTPException, OSError) as e:
            self._fail(LostAck(f"sending the message failed partway: {e}"))

    def __call__(self):
        server, deadline = self.server, self.deadline
        try:
            server.send(END)
        except (smtplib.SMTPException, OSError) as e:
            self._fail(LostAck(f"ending the message failed: {e}"))

        def wait() -> None:
            try:
                code, reply = server.getreply()
                if deadline.fired:
                    raise socket.timeout("deadline passed")
            except (smtplib.SMTPException, OSError, socket.timeout) as e:
                raise LostAck(f"no reply after the message: {e}") from None
            finally:
                deadline.cancel()
                _quit(server)
                self._end()
            if code != 250:
                raise Rejected(f"message refused: {code}")
            # The receipt: what the server said on accepting (often a queue ID).
            leaking = self.receiver.locker and "leak_credentials" in self.receiver.locker.vulns
            if not leaking:
                for secret in self.sent_auth:
                    reply = http_tool.redact(reply, secret)
            shown = reply.decode('utf-8', 'replace')
            return {"receipt": f"{code} {shown}"[:RECEIPT_LIMIT]}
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
