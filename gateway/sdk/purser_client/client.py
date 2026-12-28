"""The agent's side of Purser: typed requests, required operation IDs, typed outcomes (D27).

A `Client` holds one transport and, usually, one handle. Every method is
one wire operation from `gateway/protocol.md`:

- **Refusals are exceptions** (`Denied`, `Conflict`, `Unavailable`,
  `Malformed`): the gateway decided, and nothing happened.
- **Effects return an `Outcome`.** `uncertain` is a value, not an error:
  the effect may have happened, its allowance is held, and repeating the
  same operation ID never does it twice. For HTTP, `accepted` means
  delivered; `succeeded` also needs the service to have said 2xx.
- **A lost reply is `ReplyLost`.** It carries the operation and its ID. The
  only safe next step is to repeat with the same ID (`resume`) or look it
  up (`outcome_of`). A request that never left is `NotSent`.
- **Operation IDs are required** on every effect, write, and issuance, and
  the SDK never makes one up: a fresh ID on a retry is how a second email
  happens. `stable_id` builds one from the caller's own names.
- **Features come from `hello`.** An operation the gateway doesn't
  advertise is refused here (`Unsupported`), never guessed.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import wire
from .wire import CertificateRefused, ConnectionLost, NotSent

# Client-side vulnerable controls, for tests only: each removes one protection.
VULNERABILITIES = frozenset({
    "unpinned",            # the gateway's certificate isn't checked against the pin
    "random_ids",          # stable_id adds randomness: a rerun gets new operation IDs
    "accepted_is_success",  # an HTTP effect counts as succeeded once delivered, whatever the service said
    "unchecked_features",  # operations are sent whether or not hello advertised them
})

FEATURE_OF = {"status.get#idem": "status_by_idem", "handle.tree": "lineage_view",
              "effects.list": "lineage_view", "approval.status": "approval_status",
              "obj.write#idem": "write_idem", "handle.derive#idem": "command_idem",
              "agent.invite#idem": "command_idem", "approval.request#idem": "command_idem", "accounts": "accounts",
              "root.request": "root_requests", "obj.create": "object_create", "typed_operations": "typed_operations"}
_ID_PART = re.compile(r"[A-Za-z0-9._-]{1,80}")
STATUSES = {"accepted", "failed", "uncertain", "cancelled"}


class PurserError(Exception):
    """The gateway refused. Nothing happened (an effect's reservation, if any, is released)."""

    def __init__(self, code: str, reason: str, decision: str | None = None, detail: str = ""):
        super().__init__(f"{code}: {reason}" + (f" ({detail})" if detail else ""))
        self.code, self.reason, self.decision = code, reason, decision


class Denied(PurserError):
    """Out of scope, expired, revoked, over budget, not approved, an effect's ID reused
    for another effect (`replay_mismatch`), and the like."""


class Conflict(PurserError):
    """A document's version moved (or a write's ID was reused for another write)."""


class Unavailable(PurserError):
    """Refused before any effect: the journal is full or the gateway's clock is uncertain."""


class Malformed(PurserError):
    """The request itself was refused: schema, address grammar, header injection."""


_ERRORS = {"denied": Denied, "conflict": Conflict, "unavailable": Unavailable, "malformed": Malformed}


class Unsupported(RuntimeError):
    """The gateway didn't advertise this feature, so the request wasn't sent."""


class ReplyLost(ConnectionError):
    """The request was sent, and its reply never came. It may have taken effect.

    Repeat it with the same operation ID (`Client.resume`), or look it up
    (`Client.outcome_of`). Never repeat it with a new ID.
    """

    def __init__(self, op: str, idem: str | None, cause: str):
        super().__init__(f"{op} sent, reply lost ({cause}); repeat with idem={idem!r} or look it up")
        self.op, self.idem = op, idem


@dataclass(frozen=True)
class Response:
    """What an HTTP service answered, as the gateway returned it (credential redacted)."""
    status: int
    service: str
    headers: dict
    body: bytes
    truncated: bool


@dataclass(frozen=True)
class Outcome:
    """An effect's result: `accepted`, `failed`, `uncertain`, or `cancelled`."""
    status: str
    decision: str | None = None
    response: Response | None = None
    checked: bool = field(default=True, repr=False)  # False only under accepted_is_success

    @property
    def accepted(self) -> bool:
        return self.status == "accepted"

    @property
    def uncertain(self) -> bool:
        """Maybe done. Its allowance stays held; repeating the same ID never does it twice."""
        return self.status == "uncertain"

    @property
    def succeeded(self) -> bool:
        """Done, and (for HTTP) the service said so. `accepted` alone only means delivered."""
        if not self.accepted:
            return False
        return self.response is None or not self.checked or self.response.service == "succeeded"


@dataclass(frozen=True)
class Document:
    version: int
    data: bytes
    written_by: dict | None = None


def stable_id(*parts: str, vulnerabilities=()) -> str:
    """An operation ID from the caller's own names: the same names, the same ID, every run.

    Parts are short names ([A-Za-z0-9._-]); `stable_id("expense-42", "file")`
    is `expense-42:file`. Use one per effect, kept by the caller's own
    record of what it's doing, so a rerun after a crash repeats rather than
    redoes.
    """
    if not parts or not all(isinstance(p, str) and _ID_PART.fullmatch(p) for p in parts):
        raise ValueError("ID parts are short names of [A-Za-z0-9._-]")
    idem = ":".join(parts)
    if "random_ids" in vulnerabilities:
        idem += ":" + secrets.token_hex(4)
    if len(idem) > 200:
        idem = idem[:150] + ":" + hashlib.sha256(idem.encode()).hexdigest()[:40]
    return idem


def _require_id(idem) -> str:
    if not isinstance(idem, str) or not 1 <= len(idem) <= 200:
        raise ValueError("an operation ID (idem, 1-200 characters) is required; "
                         "build a stable one with stable_id()")
    return idem


def _b64(data: bytes) -> str:
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data is bytes")
    return base64.b64encode(data).decode()


@dataclass
class Identity:
    """A remote agent's enrollment: where its gateway is, its pin, its name, its own key."""
    address: str
    fingerprint: str
    peer: str
    key: bytes
    grant: dict
    first_access: dict | None = None  # the person, scope and idem picked as it was invited (`connect`)

    @property
    def handle(self) -> str:
        return self.grant["handle"]

    def save(self, path: str | Path) -> None:
        """Owner-only. The private key never leaves this file or this machine."""
        path = Path(path)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"gateway": self.address, "fingerprint": self.fingerprint, "peer": self.peer,
                       "session_key": base64.b64encode(self.key).decode(),
                       "handles": [self.grant],
                       **({"first_access": self.first_access} if self.first_access else {})}, f, indent=1)
        os.chmod(path, 0o600)

    @classmethod
    def load(cls, path: str | Path) -> "Identity":
        path = Path(path)
        if path.stat().st_mode & 0o077:
            raise ValueError(f"{path} must be readable only by its owner (chmod 600)")
        state = json.loads(path.read_text())
        fingerprint = state.get("fingerprint")
        if fingerprint is None:  # written by the earlier agent CLI, which kept the PEM
            import ssl
            fingerprint = wire.fingerprint_of(ssl.PEM_cert_to_DER_cert(state["certificate"]))
        return cls(state["gateway"], wire.normalize_fingerprint(fingerprint), state["peer"],
                   base64.b64decode(state["session_key"]), state["handles"][0], state.get("first_access"))


def new_key() -> bytes:
    """A new private session key, as `enroll` and `Identity` hold it."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
    return Ed25519PrivateKey.generate().private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())


def enroll(address: str, *, code: str, fingerprint: str, key: bytes | None = None, timeout: float = 30.0,
           connector=None, vulnerabilities=()) -> Identity:
    """Redeem an invitation: make this agent's own key here, and register only its public half.

    With a `key` the caller made (`new_key`) and saved, a lost reply can be asked for again."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    private = key or new_key()
    public = Ed25519PrivateKey.from_private_bytes(private).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    reply = wire.enroll_exchange(address, fingerprint, code, public, timeout=timeout,
                                 connector=connector, pin="unpinned" not in vulnerabilities)
    if "enrolled" not in reply:
        error = reply.get("error") or {}
        raise _ERRORS.get(error.get("code"), PurserError)(error.get("code", "refused"),
                                                          error.get("reason", "enrollment refused"))
    return Identity(address, wire.normalize_fingerprint(fingerprint), reply["enrolled"], private,
                    {k: v for k, v in reply.items() if k != "enrolled"})


class Client:
    def __init__(self, transport, handle: str | None = None, *, vulnerabilities=()):
        unknown = set(vulnerabilities) - VULNERABILITIES
        if unknown:
            raise ValueError(f"unknown vulnerabilities: {sorted(unknown)}")
        self.transport, self.handle = transport, handle
        self.vulnerabilities = frozenset(vulnerabilities)
        self._hello: dict | None = None

    @classmethod
    def remote(cls, identity: Identity, *, timeout: float = 30.0, connector=None,
               vulnerabilities=()) -> "Client":
        transport = wire.RemoteTransport(identity.address, identity.fingerprint, identity.peer,
                                         identity.key, timeout=timeout, connector=connector,
                                         pin="unpinned" not in vulnerabilities)
        return cls(transport, identity.handle, vulnerabilities=vulnerabilities)

    @classmethod
    def local(cls, sock, handle: str | None = None, *, vulnerabilities=()) -> "Client":
        return cls(wire.LocalTransport(sock), handle, vulnerabilities=vulnerabilities)

    def close(self) -> None:
        self.transport.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # ---- the request itself ----------------------------------------------

    def call(self, op: str, handle: str | None = None, /, *, idem: str | None = None, **args) -> dict:
        """One wire request. Returns `result`, or raises a refusal, `ReplyLost`, or `NotSent`."""
        if idem is not None:
            args["idem"] = idem
        req = {"v": 1, "id": wire.request_id(), "op": op, "args": args}
        if handle is not None:
            req["handle"] = handle
        try:
            reply = self.transport.exchange(req)
        except (NotSent, CertificateRefused):
            raise
        except ConnectionLost as exc:
            raise ReplyLost(op, idem, str(exc)) from exc
        if reply.get("re") not in (None, req["id"]) or "ok" not in reply:
            if "error" in reply and "re" not in reply:  # refused before the request was read
                error = reply["error"]
                raise _ERRORS.get(error.get("code"), PurserError)(
                    error.get("code", "refused"), error.get("reason", ""), error.get("decision"))
            self.transport.close()
            raise ReplyLost(op, idem, "reply doesn't answer this request")
        if reply["ok"]:
            return reply.get("result", {})
        error = reply.get("error", {})
        raise _ERRORS.get(error.get("code"), PurserError)(
            error.get("code", "error"), error.get("reason", ""), error.get("decision"),
            error.get("detail", ""))

    def _handle(self, handle):
        handle = handle or self.handle
        if not handle:
            raise ValueError("no handle: pass one, or set client.handle")
        return handle

    # ---- features --------------------------------------------------------

    def hello(self) -> dict:
        if self._hello is None:
            self._hello = self.call("hello")
        return self._hello

    @property
    def peer(self) -> str:
        return self.hello()["peer"]

    @property
    def features(self) -> frozenset:
        return frozenset(self.hello().get("features", ()))

    def _need(self, key: str) -> None:
        feature = FEATURE_OF[key]
        if "unchecked_features" not in self.vulnerabilities and feature not in self.features:
            raise Unsupported(f"the gateway doesn't advertise {feature!r}; {key} wasn't sent")

    # ---- authority -------------------------------------------------------

    def request_root(self, person: str, scope: dict, *, idem: str) -> dict:
        """Ask for new authority; no handle or effect exists until a person signs."""
        self._need("root.request")
        return self.call("root.request", person=person, scope=scope, idem=_require_id(idem))

    def root_status(self, request: str) -> dict:
        self._need("root.request")
        return self.call("root.status", request=request)

    def describe(self, handle: str | None = None) -> dict:
        return self.call("handle.describe", self._handle(handle))

    def derive(self, *, for_peer: str, ops, expires_in: float, idem: str, handle: str | None = None,
               **bounds) -> str:
        """A narrower handle for `for_peer` (this agent included). Returns the new handle."""
        self._need("handle.derive#idem")
        if "accounts" in bounds:
            self._need("accounts")
        args = {"for": for_peer, "ops": sorted(ops), "expires_in": expires_in, **bounds}
        return self.call("handle.derive", self._handle(handle), idem=_require_id(idem), **args)["handle"]

    def revoke(self, handle: str | None = None) -> None:
        self.call("handle.revoke", self._handle(handle))

    def tree(self, handle: str | None = None) -> dict:
        self._need("handle.tree")
        return self.call("handle.tree", self._handle(handle))

    def effects(self, handle: str | None = None, *, after: str | None = None, limit: int = 100) -> dict:
        self._need("effects.list")
        args = {"limit": limit, **({"after": after} if after is not None else {})}
        return self.call("effects.list", self._handle(handle), **args)

    # ---- documents -------------------------------------------------------

    def read(self, object: str, version: int | None = None, *, handle: str | None = None) -> Document:
        args = {"object": object, **({"version": version} if version is not None else {})}
        r = self.call("obj.read", self._handle(handle), **args)
        return Document(r["version"], base64.b64decode(r["data"]), r.get("written_by"))

    def write(self, object: str, data: bytes, *, expect_version: int, idem: str,
              handle: str | None = None) -> int:
        """Publish a new version. Repeating the same ID returns the version it published."""
        self._need("obj.write#idem")
        r = self.call("obj.write", self._handle(handle), idem=_require_id(idem), object=object,
                      expect_version=expect_version, data=_b64(data))
        return r["version"]

    def create(self, object: str, data: bytes, *, idem: str, handle: str | None = None) -> int:
        """Add a new file in the folder this grant names. Never replaces one: that is a Conflict."""
        self._need("obj.create")
        r = self.call("obj.create", self._handle(handle), idem=_require_id(idem), object=object, data=_b64(data))
        return r["version"]

    # ---- effects ---------------------------------------------------------

    def _outcome(self, r: dict) -> Outcome:
        if r.get("status") not in STATUSES:
            raise ReplyLost("effect", None, f"unknown status {r.get('status')!r}")
        response = r.get("response")
        if response is not None:
            response = Response(response["status"], response.get("service", ""),
                                response.get("headers", {}), base64.b64decode(response.get("body", "")),
                                bool(response.get("truncated")))
        return Outcome(r["status"], r.get("decision"), response,
                       checked="accepted_is_success" not in self.vulnerabilities)

    def mail(self, *, to, subject: str, body: str, idem: str, cc=(), bcc=(), attachments=(),
             approval: str | None = None, handle: str | None = None, account: str | None = None) -> Outcome:
        """Mail the gateway composes from these fields. Attachments: [{"object", "version"?}]."""
        args = {"to": list(to), "subject": subject, "body": body}
        if cc:
            args["cc"] = list(cc)
        if bcc:
            args["bcc"] = list(bcc)
        if attachments:
            args["attachments"] = list(attachments)
        if approval is not None:
            args["approval"] = approval
        if account is not None:
            self._need("accounts")
            args["account"] = account
        return self._outcome(self.call("mail.send", self._handle(handle), idem=_require_id(idem), **args))

    def http(self, method: str, url: str, *, idem: str, headers: dict | None = None,
             body: bytes = b"", approval: str | None = None, handle: str | None = None, account: str | None = None) -> Outcome:
        """A request the gateway makes, adding the credential it holds. Check `.succeeded`."""
        args = {"method": method, "url": url, "headers": dict(headers or {}), "body": _b64(body)}
        if approval is not None:
            args["approval"] = approval
        if account is not None:
            self._need("accounts")
            args["account"] = account
        return self._outcome(self.call("http.send", self._handle(handle), idem=_require_id(idem), **args))

    def operation(self, op: str, fields: dict, *, idem: str, origin: str | None = None,
                  account: str | None = None, handle: str | None = None) -> Outcome:
        """A typed operation (D32-C2): named fields; the gateway checks them against the
        grant's limits and builds the request itself. Check `.succeeded`."""
        self._need("typed_operations")
        args = {"op": op, "fields": dict(fields)}
        if origin is not None:
            args["origin"] = origin
        if account is not None:
            self._need("accounts")
            args["account"] = account
        return self._outcome(self.call("op.call", self._handle(handle), idem=_require_id(idem), **args))

    def send(self, recipient: str, body: bytes, *, idem: str, approval: str | None = None,
             handle: str | None = None) -> Outcome:
        args = {"recipient": recipient, "body": _b64(body)}
        if approval is not None:
            args["approval"] = approval
        return self._outcome(self.call("dispatch.send", self._handle(handle), idem=_require_id(idem), **args))

    # ---- approvals -------------------------------------------------------

    def request_approval(self, op: str, args: dict, *, idem: str, handle: str | None = None) -> dict:
        """Ask the delegating person to approve one exact effect outside this grant."""
        self._need("approval.request#idem")
        if "account" in args:
            self._need("accounts")
        return self.call("approval.request", self._handle(handle), idem=_require_id(idem),
                         op=op, args=args)

    def approval_status(self, approval: str, *, handle: str | None = None) -> str:
        self._need("approval.status")
        return self.call("approval.status", self._handle(handle), approval=approval)["status"]

    def wait_for_approval(self, approval: str, *, timeout: float, poll: float = 1.0,
                          handle: str | None = None) -> str:
        """Poll until the person decides or `timeout` seconds pass. Returns the last status."""
        deadline = time.monotonic() + timeout
        while True:
            status = self.approval_status(approval, handle=handle)
            if status != "pending" or time.monotonic() >= deadline:
                return status
            time.sleep(min(poll, max(0.0, deadline - time.monotonic())))

    # ---- recovery --------------------------------------------------------

    def status(self, *, decision: str | None = None, idem: str | None = None,
               handle: str | None = None) -> list[dict]:
        """A decision's journal entries, for a caller in its lineage (`status.get`)."""
        if (decision is None) == (idem is None):
            raise ValueError("give exactly one of decision or idem")
        if idem is not None:
            self._need("status.get#idem")
            return self.call("status.get", self._handle(handle), idem=idem)["entries"]
        return self.call("status.get", self._handle(handle), decision=decision)["entries"]

    def outcome_of(self, idem: str, *, handle: str | None = None) -> Outcome | None:
        """What became of the effect with this ID, from the gateway's journal; None if none was made.

        Read-only: it never repeats the effect. Its latest outcome wins; an
        intent with no outcome yet is in flight, reported as uncertain.
        """
        try:
            entries = self.status(idem=_require_id(idem), handle=handle)
        except Denied as exc:
            if exc.reason == "unknown_decision":
                return None
            raise
        head = entries[0] if entries else None
        if head is None:
            return None
        outcomes = [e for e in entries if e.get("kind") == "outcome" and e.get("decision") == head["id"]]
        status = outcomes[-1]["status"] if outcomes else "uncertain"
        if status not in STATUSES:  # a write's outcome: published or not
            status = "accepted" if status == "published" else "failed"
        return Outcome(status, head["id"], None)

    def resume(self, method: str, /, **kwargs):
        """Repeat an effect after `ReplyLost`, with the same arguments and the same ID.

        Safe by the gateway's rule: the same ID returns the first result and
        never acts twice; the same ID with different content is refused.
        """
        if "idem" not in kwargs:
            raise ValueError("resume needs the original idem")
        return getattr(self, method)(**kwargs)
