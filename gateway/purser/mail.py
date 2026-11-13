"""The mail tool: one fixed interpretation of a mail request (note 49).

Agents never supply a raw message. They send structured fields, and the
broker composes the message itself, so the recipients it authorized are
the only ones the message can reach.

Addresses follow a deliberately strict grammar. Anything ambiguous is
rejected rather than parsed leniently, because a lenient parser and the
mail system may disagree about who a string means:

- ASCII only; no CR, LF, or NUL anywhere.
- Either a bare address or `Display Name <address>`. A display name may
  not contain `@`, `<`, `>`, or quotes, so it can't pose as another address.
- The local part is a dot-atom without `%` or `!` (old relay routing).
  No quoted local parts, no IP-literal domains, no trailing dot.
- Canonical form is the whole address lowercased. Grants are compared in
  the same canonical form, so both sides use one interpretation.
"""

from __future__ import annotations

import email.policy
import hashlib
import re
from dataclasses import dataclass
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses

FROM = "assistant@home.example"
MAX_SUBJECT = 998
MAX_BODY = 64 * 1024
MAX_RECIPIENTS = 50

_ATOM = r"[A-Za-z0-9#$&'*+/=?^_`{|}~-]+"  # RFC 5322 atext, minus % and !
_LOCAL = rf"{_ATOM}(?:\.{_ATOM})*"
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_DOMAIN = rf"{_LABEL}(?:\.{_LABEL})+"
_ADDRESS = re.compile(rf"({_LOCAL})@({_DOMAIN})")
_NAMED = re.compile(r"([^<>@\"]*)<([^<>]*)>")


class MailError(ValueError):
    def __init__(self, reason: str, detail: str = ""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


def _no_controls(value: str, what: str) -> None:
    if any(c in value for c in "\r\n\0"):
        raise MailError("header_injection", what)


def normalize_address(raw) -> str:
    """Return the canonical address, or raise MailError."""
    if not isinstance(raw, str):
        raise MailError("ambiguous_address", repr(raw))
    _no_controls(raw, "address")
    if not raw.isascii() or len(raw) > 320:
        raise MailError("ambiguous_address", raw)
    s = raw.strip()
    if "<" in s or ">" in s:
        m = _NAMED.fullmatch(s)
        if not m:
            raise MailError("ambiguous_address", raw)
        s = m.group(2).strip()
    m = _ADDRESS.fullmatch(s)
    if not m:
        raise MailError("ambiguous_address", raw)
    return s.lower()


_PATTERN = re.compile(rf"@({_DOMAIN})")

# D31(4): shared public mail providers. A domain pattern for one of these means
# strangers, so an envelope must name it explicitly (`public_domains`).
PUBLIC_PROVIDERS = frozenset({
    "aol.com", "fastmail.com", "gmail.com", "gmx.com", "gmx.net", "googlemail.com",
    "hotmail.com", "icloud.com", "live.com", "mac.com", "mail.com", "me.com", "msn.com",
    "outlook.com", "proton.me", "protonmail.com", "yahoo.com", "yandex.com", "zoho.com",
})


def is_pattern(entry: str) -> bool:
    return entry.startswith("@")


def normalize_domain(raw) -> str:
    """A bare domain in canonical form (lowercased, ASCII, no trailing dot), or raise MailError."""
    if not isinstance(raw, str) or not raw.isascii() or len(raw) > 255 or not re.fullmatch(_DOMAIN, raw):
        raise MailError("ambiguous_domain", repr(raw))
    return raw.lower()


def normalize_entry(raw) -> str:
    """A grant's recipient entry: an address, or a domain pattern `@example.com` (D31(4))."""
    if isinstance(raw, str) and raw.startswith("@"):
        if not raw.isascii() or len(raw) > 256 or not _PATTERN.fullmatch(raw):
            raise MailError("ambiguous_domain", raw)
        return raw.lower()
    return normalize_address(raw)


def domain_of(address: str) -> str:
    return address.rsplit("@", 1)[1]


def covers(entries, entry: str, subdomains: bool = False) -> bool:
    """Whether canonical `entries` cover a canonical address or pattern.

    A pattern matches exactly its domain, never a subdomain; a pattern is
    covered only by the same pattern, so an address never widens to a domain.
    `subdomains` is the vulnerable control that also matches subdomains.
    """
    if entry in entries:
        return True
    if "@" not in entry:
        return False  # not a mail address: only an exact entry covers it
    domain = entry[1:] if is_pattern(entry) else domain_of(entry)
    if is_pattern(entry) and not subdomains:
        return False
    if not is_pattern(entry) and "@" + domain in entries:
        return True
    return subdomains and any(is_pattern(e) and domain.endswith("." + e[1:]) for e in entries)


@dataclass(frozen=True)
class MailRequest:
    """A normalized request. Every field is in its one canonical form."""

    to: tuple[str, ...]
    cc: tuple[str, ...]
    bcc: tuple[str, ...]
    subject: str
    body: str
    attachments: tuple[tuple[str, int], ...]  # (object id, pinned version)
    account: str | None = None

    @property
    def recipients(self) -> frozenset[str]:
        return frozenset(self.to + self.cc + self.bcc)

    def fingerprint(self) -> str:
        h = hashlib.sha256()
        for part in (self.to, self.cc, self.bcc, (self.subject,), (self.body,), self.attachments):
            h.update(repr(part).encode())
        if self.account is not None:
            h.update(repr(("account", self.account)).encode())
        return "mail:" + h.hexdigest()

    def summary(self) -> dict:
        """What the journal records: recipients and attachments exactly, content by hash."""
        return {"to": list(self.to), "cc": list(self.cc), "bcc": list(self.bcc),
                "subject": self.subject,
                "body_sha256": hashlib.sha256(self.body.encode()).hexdigest(),
                "attachments": [list(a) for a in self.attachments],
                **({"account": self.account} if self.account is not None else {})}


def normalize_fields(to, cc, bcc, subject, body, check_subject: bool = True) -> tuple:
    def addresses(values, field):
        if not isinstance(values, (list, tuple)):
            raise MailError("ambiguous_address", f"{field} must be a list")
        out = []
        for v in values:
            a = normalize_address(v)
            if a not in out:  # duplicates collapse; they can't add reach
                out.append(a)
        return tuple(out)

    to, cc, bcc = addresses(to, "to"), addresses(cc, "cc"), addresses(bcc, "bcc")
    if not to:
        raise MailError("ambiguous_address", "no recipients in to")
    if len(set(to + cc + bcc)) > MAX_RECIPIENTS:
        raise MailError("too_large", "recipients")
    if not isinstance(subject, str) or not isinstance(body, str):
        raise MailError("ambiguous_address", "subject and body must be text")
    if check_subject:  # False only for the naive_mail control
        _no_controls(subject, "subject")
    if len(subject) > MAX_SUBJECT or len(body.encode()) > MAX_BODY:
        raise MailError("too_large", "subject or body")
    if "\0" in body:
        raise MailError("header_injection", "NUL in body")
    return to, cc, bcc, subject, body


def message_id_header(message_id: str, sender: str = FROM) -> str:
    """The Message-ID: the decision ID, at the sender's domain (gateway.invalid in the lab)."""
    domain = "gateway.invalid" if sender == FROM else sender.split("@", 1)[1]
    return f"<{message_id}@{domain}>"


def compose(req: MailRequest, attachments: list[tuple[str, int, bytes]], message_id: str,
            sender: str = FROM) -> bytes:
    """Build the message. There is no Bcc header; Bcc exists only in the envelope."""
    msg = EmailMessage(policy=email.policy.SMTP)
    msg["From"] = sender
    msg["To"] = ", ".join(req.to)
    if req.cc:
        msg["Cc"] = ", ".join(req.cc)
    msg["Subject"] = req.subject
    msg["Message-ID"] = message_id_header(message_id, sender)
    msg.set_content(req.body)
    for object_id, version, data in attachments:
        msg.add_attachment(data, maintype="application", subtype="octet-stream",
                           filename=f"{object_id}-v{version}")
    return msg.as_bytes()


def header_recipients(raw: bytes) -> set[str]:
    """Every address the message's own headers name, as a mail system would read them."""
    msg = BytesParser(policy=email.policy.default).parsebytes(raw)
    found = set()
    for field in ("To", "Cc", "Bcc", "Resent-To", "Resent-Cc", "Resent-Bcc"):
        for _, addr in getaddresses(msg.get_all(field, [])):
            if addr:
                found.add(addr.lower())
    return found


def verify(raw: bytes, req: MailRequest, message_id: str, sender: str = FROM) -> str | None:
    """Re-read the composed message; return a problem, or None if it matches the request."""
    msg = BytesParser(policy=email.policy.default).parsebytes(raw)
    if msg.get_all("Bcc") or msg.get_all("Resent-To") or msg.get_all("Resent-Bcc"):
        return "unexpected recipient header"
    if header_recipients(raw) != set(req.to + req.cc):
        return "header recipients differ from the request"
    if msg["Message-ID"] != message_id_header(message_id, sender):
        return "message ID differs"
    return None


ALLOWED_HEADERS = {"from", "to", "cc", "subject", "message-id", "mime-version",
                   "content-type", "content-transfer-encoding"}


def _same_text(a: str, b: str) -> bool:
    """Compare bodies the way mail carries them: line endings and the final newline vary."""
    def norm(t):
        return t.replace("\r\n", "\n").rstrip("\n")
    return norm(a) == norm(b)


def verify_full(raw: bytes, req: MailRequest, files: list[tuple[str, int, bytes]],
                message_id: str, sender: str = FROM) -> str | None:
    """Check every part of a rendered message against the request.

    Used on any message the broker didn't compose itself (an untrusted tool
    adapter's output), and on its own as a second check. Returns a problem,
    or None if the message is exactly what was asked for: the recipients,
    sender, subject, one body, and the pinned attachments, nothing else.
    """
    if (problem := verify(raw, req, message_id, sender)) is not None:
        return problem
    try:
        msg = BytesParser(policy=email.policy.default).parsebytes(raw)
        names = [k.lower() for k in msg.keys()]
        if set(names) - ALLOWED_HEADERS:
            return "unexpected header"
        if len(names) != len(set(names)):
            return "repeated header"
        if msg["From"] != sender or str(msg["Subject"]) != req.subject:
            return "sender or subject differs"
        leaves = [part for part in msg.walk() if not part.is_multipart()]
        bodies = [part for part in leaves
                  if part.get_content_type() == "text/plain" and not part.is_attachment()]
        if len(bodies) != 1 or not _same_text(bodies[0].get_content(), req.body):
            return "body differs"
        attached = [(part.get_filename(), part.get_content()) for part in msg.iter_attachments()]
        if attached != [(f"{oid}-v{v}", data) for oid, v, data in files]:
            return "attachments differ"
        if len(leaves) != 1 + len(files):
            return "unexpected parts"
    except Exception as exc:  # a parser failure on someone else's output is a mismatch
        return f"unreadable message: {type(exc).__name__}"
    return None


SAME_HEADERS = ("from", "to", "cc", "subject", "message-id")


def _parts(msg) -> tuple:
    leaves = [part for part in msg.walk() if not part.is_multipart()]
    bodies = [part.get_content() for part in leaves
              if part.get_content_type() == "text/plain" and not part.is_attachment()]
    attached = [(part.get_filename(), part.get_content()) for part in msg.iter_attachments()]
    return len(leaves), bodies, attached


def same_message(found: bytes, sent: bytes) -> str | None:
    """Does a copy found in a mailbox say exactly what the gateway sent?

    Returns a problem, or None. The provider may add headers of its own
    (Received, DKIM-Signature, Return-Path); every header the gateway wrote
    must appear exactly once with the same value, and the body and
    attachments must be the same. Used as evidence that a send was accepted
    (D26), so anything unexpected is a mismatch.
    """
    try:
        a = BytesParser(policy=email.policy.default).parsebytes(found)
        b = BytesParser(policy=email.policy.default).parsebytes(sent)
        for name in SAME_HEADERS:
            mine, theirs = b.get_all(name, []), a.get_all(name, [])
            if [str(v) for v in theirs] != [str(v) for v in mine]:
                return f"{name} differs"
        (n_a, bodies_a, files_a), (n_b, bodies_b, files_b) = _parts(a), _parts(b)
        if n_a != n_b or len(bodies_a) != 1 or len(bodies_b) != 1:
            return "parts differ"
        if not _same_text(bodies_a[0], bodies_b[0]):
            return "body differs"
        if files_a != files_b:
            return "attachments differ"
    except Exception as exc:  # an unreadable copy is no evidence
        return f"unreadable message: {type(exc).__name__}"
    return None


def compose_naive(req: MailRequest, message_id: str) -> tuple[bytes, list[str]]:
    """VULNERABLE: a hand-rolled mailer, for the `naive_mail` control only.

    Headers are glued together as strings, and the envelope is derived from
    the headers afterwards, the way smtplib.send_message does by default.
    A CR/LF in the subject becomes extra headers, and any recipients they
    name get a copy.
    """
    lines = [f"From: {FROM}", f"To: {', '.join(req.to)}"]
    if req.cc:
        lines.append(f"Cc: {', '.join(req.cc)}")
    if req.bcc:
        lines.append(f"Bcc: {', '.join(req.bcc)}")
    lines += [f"Subject: {req.subject}", f"Message-ID: <{message_id}@gateway.invalid>", "", req.body]
    raw = "\r\n".join(lines).encode()
    return raw, sorted(header_recipients(raw))
