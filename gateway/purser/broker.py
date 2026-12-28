"""The trusted broker: issues handles, checks authority, performs every effect.

Callers are identified by a peer ID that the connection layer supplies;
nothing a caller sends can set it.

Evaluation order follows note 18, restricted to what the D2 claim needs:

1. Validate: the handle exists and is held by this peer.
2. Dependencies: the clock is trustworthy, and no grant in the chain is
   revoked or expired.
3. Operation: the handle grants this operation.
4. Scope and limits: the target is in scope, and every budget pool on the
   chain has room.
5. Decision: mutating effects need journal room for intent and outcome,
   beyond the protected reserve.

All state lives in SQLite (in memory by default, a file for the broker
process) and changes inside transactions. Checks that can deny happen
before a transaction opens, so a denial's journal entry is never rolled
back. The broker is single-threaded, so nothing else runs between a check
and the transaction that follows it, except at the named points below.

Points, in order, where the harness can pause, crash, or race the broker:

    write.admitted  write.intent   write.published
    send.admitted   send.intent    send.connected   send.uploaded   send.handed

`*.intent` means the durable intent (and, for sends, the budget
reservation) is committed. A send is checked once more after its intent
and before handoff (note 40): a revocation that lands there cancels the
send, and the live check is evidence that nothing went out, so the
reservation is released. `send.connected` follows opening the connection,
and `send.uploaded` follows sending all of a mail but its end (mail through
a mail server only). Neither holds the lock, and each is followed by the
final check. A revocation at `send.uploaded` stops the mail but keeps its
reservation: part of it did go out. After a crash, `recover()` resolves anything
left between intent and outcome without ever inventing a success.

`vulnerabilities` switches off one protection each. They exist only so the
tests can prove they would catch that failure (note 58, vulnerable builds).
"""

from __future__ import annotations

import base64
import binascii
import functools
import hashlib
import json
import secrets
import sqlite3
import threading
from collections import defaultdict
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Iterable, Mapping
from urllib.parse import urlparse

from . import display, http_tool, mail
from .remote import PEER_NAME, approval_message, person_message, verify_signature
from .webauthn import check_assertion
from .clock import ElapsedClock, VirtualClock
from .journal import Journal
from . import migrations
from . import locker as credential_store
from . import accounts as account_store
from . import root_requests
from . import account_changes
from . import objects as object_store
from . import operations as typed
from . import mounts as mount_store
from .receiver import FakeReceiver, LostAck, Rejected
from .store import UnknownObject, VersionedStore

OPS = frozenset({"read", "write", "send", "derive", "http"})

VULNERABILITIES = mount_store.VULNERABILITIES | credential_store.VULNERABILITIES | account_store.VULNERABILITIES | root_requests.VULNERABILITIES | account_changes.VULNERABILITIES | object_store.VULNERABILITIES | frozenset({
    "no_commit_recheck",  # commit trusts the admission check (T3)
    "name_resolution",    # check the admitted object, write whatever the name means now (T1)
    "no_peer_binding",    # a handle works from any connection (T1, T2)
    "per_grant_budget",   # each derived handle gets fresh copies of its pools (T7)
    "naive_mail",         # hand-built mail headers; recipients taken from the headers (mail tool)
    # Server-level, for remote sessions:
    "unsigned_remote",    # trust the claimed peer without checking the signature
    "no_replay_check",    # signature doesn't cover the connection's challenge or sequence
    "no_write_reservation",  # a write doesn't reserve its object between intent and publish
    "self_approval",      # approvals aren't limited to a person holding an ancestor grant
    "approval_unbound",   # an approval isn't bound to its requester and exact request
    "trust_adapter",      # an untrusted tool adapter's output is sent without reading it back
    "unsigned_approval",  # a decision isn't checked against the person's key
    "unbound_display",    # the text the person was shown isn't checked against the record
    "no_recovery_wait",   # the operator enrolls a new key at once for anyone (D20)
    "unsigned_person_action",  # a person's device action isn't checked against their keys
    "forget_revocations",  # device revocations are kept in memory only
    "enroll_without_existing_device",  # a phone added under a device's window is active without confirmation (D33-C1)
    "pending_device_signs",  # a pending device counts as active: it signs in, approves and acts
    "first_key_unconfirmed",  # a first key made in the portal is active without the operator's yes (D35(3))
    "first_key_any_fingerprint",  # the operator's yes confirms a first key whatever fingerprint was shown
    "enroll_code_reuse",  # a pairing code works again after it was redeemed
    "portal_stop_widens",  # "stop everything" also revokes roots its signed text didn't list (D33-C3)
    "invite_agent_authority",  # a person's agent invitation carries `derive`, not zero operations (step 56)
    "invite_root_lingers",  # the short root behind an agent invitation outlives the invitation (step 56)
    "enroll_retry_any_key",  # a used invitation answers again whatever key asks, not only the one it enrolled (step 66)
    "remove_any_agent",  # a person may remove an agent someone else admitted (step 66)
    "remove_keeps_session",  # removing an agent leaves it able to sign in and ask (step 66)
    "remove_keeps_grants",  # removing an agent leaves what the person signed for it live (step 66)
    "old_invite_owns_agent",  # an ended session's invitation still counts for a later one with the same key
    "reused_name_keeps_grants",  # a new agent under a used name can use what others signed for the old one
    "first_access_unmarked",  # a first request that differs from what the person picked isn't pointed out (step 66)
    "approval_beyond_delegate",  # a person approves past a grant someone else gave them (D19-C1, step 67)
    "approval_typed_raw",  # an approval lets raw HTTP reach what a typed operation covers (step 67)
    "approval_beyond_unsaid",  # the signed text doesn't say an effect is outside the agent's grant (step 67)
    "approval_late_refusal",  # a request nobody could approve still waits on the person (step 67)
    "estimated_waits",    # recovery waits count estimated time, not only measured time
    "trust_wall_clock",   # after a reboot, the wall clock's account of the gap is trusted
    "invite_reusable",    # an invitation's code works again after it was redeemed
    "invite_claims_names",  # an invitation may name a peer that already exists
    "invite_wider",       # an invitation isn't held to the inviter's own bounds
    "leak_credentials",   # an HTTP response goes back to the agent without redaction
    "loose_paths",        # an HTTP path matches an endpoint by plain prefix, unchecked
    "follow_redirects",   # the gateway follows redirects, credential and all
    "open_status",        # status.get answers for any decision, whoever asks
    "flat_writes",        # a grant's write scope is ignored: every object in it is writable
    "unpinned_reads",     # a pinned object can be read at any version
    "create_any_path",    # a new file may go outside the folder its grant names (D32-C5)
    "create_uncounted",   # new files don't count against the number the person signed
    "create_unowned_folder",  # a person may allow new files in a folder that isn't theirs
    "no_write_idem",      # a write's operation ID is ignored: a retry writes again
    "approver_pays_alone",  # an approved effect skips the requester's own pools (before D23)
    "truncate_then_redact",  # an HTTP body is cut at the limit before the credential is removed
    "redact_current_credential",  # a response is redacted with the origin's credential now, not the one sent
    "settle_twice",       # settling an outcome doesn't check the send is still in the state expected
    "reconcile_unauthorized",  # reconciliation resends an uncertain effect without live authority (D24)
    "check_before_connect",  # the final check precedes connecting, which runs under the lock
    "upload_under_lock",  # a mail server slow to take a message holds the broker's lock (step 62)
    "no_upload_recheck",  # authority isn't checked again between a message's upload and its end (step 62)
    "no_effect_deadline",  # HTTP and SMTP have a timeout per socket operation, not per phase
    "no_fsync",           # the file store renames without syncing: a power cut can undo a version
    "adapter_lab_sender",  # the mail adapter renders with the lab's sender, not the configured one
    "lineage_wide",       # handle.tree and effects.list show the whole tree from the root (D25)
    "idem_any_parent",    # an issuance replay ignores which grant issued it
    "approval_status_open",  # approval.status answers anyone
    "status_idem_unscoped",  # status.get by operation ID ignores the caller's lineage
    "evidence_unchecked",  # any mailbox copy with the right Message-ID settles a send, unread (D26)
    "evidence_guessable",  # the Message-ID is the decision ID alone, which an agent knows (D26)
    "absence_refunds",    # an evidence copy not found settles the send as failed (D26)
    "resend_after_window",  # reconciliation resends after the origin may have forgotten the key (D29)
    "sequential_idempotency_keys",  # an Idempotency-Key is the bare decision ID, repeated by any new gateway
    "ignore_newer_schema",  # state written by a newer Purser is opened anyway (step 33)
    "migrate_without_transaction",  # a migration that fails partway leaves its changes (step 33)
    "migrate_without_backup",  # an existing database is migrated without saving a copy first (step 33)
    # Admission limits and read budgets (D32-C1, step 43)
    "unlimited_depth",              # delegation chains may grow without bound
    "unlimited_pending_approvals",  # a lineage may hold any number of pending approval requests
    "unlimited_connections",        # connections are accepted without a total or per-peer limit
    "unsigned_forever",             # a remote connection may stay open without ever signing in (step 62)
    "unsigned_keep_slots",          # a full gateway turns agents away, keeping unsigned connections (step 62)
    "keep_all_replies",             # every reply is kept until its connection closes (step 62)
    "unmetered_reads",              # reads never spend a read budget
    "per_grant_reads",              # each delegate gets fresh copies of its parent's read budgets
    # Typed operations and spend pools (D32-C2, step 44)
    "typed_unchecked_limits",       # a typed call is built without checking its grant's limits
    "typed_open_tools",             # a Gemini call may carry web tools and links Google fetches (step 62)
    "typed_widen_derive",           # a delegate's typed operation may be wider than its parent's
    "spend_unshared",               # each delegate gets fresh copies of its parent's spend pools
    "spend_unreserved",             # a typed call's money is never reserved against spend pools
})


def _weighted(entries):
    """(pool, units) for each charged entry: a pool ID counts one, [pool, n] counts n."""
    for entry in entries:
        yield (entry, 1) if isinstance(entry, str) else (entry[0], int(entry[1]))

# D32-C1: admission limits. service.json `limits` may change any of them.
DEFAULT_LIMITS = {"connections_per_peer": 16, "connections": 256, "pending_approvals": 10,
                  "pending_root_requests": 5, "delegation_depth": 8,
                  # From accepting a remote connection to its first signed request.
                  "sign_in_seconds": 10}


def admission_limits(value) -> dict:
    """The defaults, with any configured values: each a positive integer."""
    if value is None:
        return dict(DEFAULT_LIMITS)
    if (not isinstance(value, dict) or set(value) - set(DEFAULT_LIMITS)
            or any(type(v) is not int or not 1 <= v <= 1_000_000 for v in value.values())):
        raise ValueError(f"limits takes positive integers for {sorted(DEFAULT_LIMITS)}")
    return {**DEFAULT_LIMITS, **value}

# What `hello` reports, so a client asks instead of guessing.
FEATURES = ("object_views", "write_idem", "requester_pools", "send_decision", "status_by_idem",
            "command_idem", "invite_reissue", "approval_status", "read_attribution",
            "http_service_outcome", "effect_seconds", "lineage_view", "accounts", "object_shares",
            "recipient_envelopes", "read_budgets", "journal_time", "typed_operations", "mapped_files",
            "object_create")

APPROVAL_TTL = 300.0  # seconds of elapsed time a request for approval stays open
PREVIEW_BYTES = 4000  # how much of a large body or document a person is shown
RECOVERY_WAIT = 72 * 3600.0  # elapsed seconds before a recovery can enroll a key (D20)
RECOVERY_VALID = 24 * 3600.0  # how long after that it stays usable
ACTION_TTL = 300.0  # how long a person has to sign an action they started
ENROLL_SECONDS = 600.0  # a window a person's own device opens, and the time to confirm what it added (D33-C1)
INVITE_TTL = 600.0  # how long an invitation to a remote agent stays open, by default
INVITE_MAX = 3600.0  # and at most

# Actions a person signs on one of their active devices. The target is "" for
# pair, a new Ed25519 public key (base64) for replace_key, a device ID for
# revoke_device, a recovery ID for cancel_recovery, an agent's peer name for
# remove_agent, and for invite_agent the new agent's peer name, or that and the first
# access it will ask for, as the canonical JSON {"access": SCOPE, "agent": NAME}.
PERSON_ACTIONS = {"pair", "replace_key", "revoke_device", "cancel_recovery", "revoke_root",
                  "share_object", "revoke_share", "confirm_device", "revoke_all_roots", "invite_agent",
                  "remove_agent"}


def key_fingerprint(key: bytes) -> str:
    """A device key's short fingerprint, as the device itself shows it: SHA-256, 16 hex digits."""
    digest = hashlib.sha256(key).hexdigest()[:16].upper()
    return " ".join(digest[i:i + 4] for i in range(0, 16, 4))

# Effects a person can approve: (required args, optional args, operation the requester must hold).
APPROVABLE = {
    "mail.send": ({"to", "subject", "body"}, {"cc", "bcc", "attachments", "account"}, "send"),
    "dispatch.send": ({"recipient", "body"}, set(), "send"),
    "obj.write": ({"object", "expect_version", "data"}, set(), "write"),
    "http.send": ({"method", "url"}, {"headers", "body", "account"}, "http"),
}


def _send_fingerprint(recipient: str, body: bytes) -> str:
    # Each kind of effect has its own prefix, so no two kinds can share a fingerprint.
    return f"send:{recipient}:{hashlib.sha256(body).hexdigest()}"


def _write_fingerprint(oid: str, expect_version: int, data: bytes) -> str:
    return f"write:{oid}:{expect_version}:{hashlib.sha256(data).hexdigest()}"


def _preview(data: bytes) -> dict:
    """What a person is shown of some bytes: the text, or as much as fits, and how much there is."""
    return {"text": data[:PREVIEW_BYTES].decode("utf-8", "replace"), "size": len(data),
            "complete": len(data) <= PREVIEW_BYTES,
            "sha256": hashlib.sha256(data).hexdigest()}

# Send statuses. "intent" is internal: recorded, not yet resolved.
TERMINAL = {"accepted", "failed", "cancelled"}


def _locked(method):
    """Run a public broker method holding the broker's lock."""
    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        with self.lock:
            return method(self, *args, **kwargs)
    return wrapper


class ComposeMismatch(Exception):
    """The composed message doesn't match what was authorized. Raised before handoff."""


class Denied(Exception):
    def __init__(self, code: str, reason: str, decision: str | None = None):
        super().__init__(f"{code}: {reason}")
        self.code = code
        self.reason = reason
        self.decision = decision


@dataclass
class Grant:
    gid: str
    token: str
    holder: str
    parent: str | None
    ops: frozenset[str]
    objects: frozenset[str]
    recipients: frozenset[str]
    expires_at: float
    pools: tuple[str, ...]
    revoked: bool = False
    max_recipients: int | None = None  # per message; None means only the global limit
    endpoints: frozenset[str] = frozenset()  # HTTP: "METHOD scheme://host/path" (http_tool)
    # Object views. `writes`: which objects `write` may change (None: all of them).
    # `pins`: objects readable only at one version, and never writable.
    writes: frozenset[str] | None = None
    pins: dict[str, int] = field(default_factory=dict)
    accounts: frozenset[str] = frozenset()

    @classmethod
    def from_row(cls, row) -> Grant:
        (gid, token, holder, parent, ops, objects, recipients, expires_at, pools, revoked,
         max_recipients, endpoints, writes, pins, accounts) = row
        return cls(gid, token, holder, parent, frozenset(json.loads(ops)),
                   frozenset(json.loads(objects)), frozenset(json.loads(recipients)),
                   expires_at, tuple(json.loads(pools)), bool(revoked), max_recipients,
                   frozenset(json.loads(endpoints)),
                   None if writes is None else frozenset(json.loads(writes)), json.loads(pins), frozenset(json.loads(accounts)))

    @property
    def writable(self) -> frozenset[str]:
        """Objects `write` may change: the write scope, never a pinned object."""
        scope = self.objects if self.writes is None else self.writes
        return frozenset(scope) - frozenset(self.pins)

    def bounds(self) -> dict:
        return {"ops": sorted(self.ops), "objects": sorted(self.objects),
                "recipients": sorted(self.recipients), "endpoints": sorted(self.endpoints),
                "writes": None if self.writes is None else sorted(self.writes),
                "pins": dict(sorted(self.pins.items())), "accounts": sorted(self.accounts),
                "expires_at": self.expires_at, "pools": list(self.pools),
                "max_recipients": self.max_recipients}


@dataclass
class Pool:
    pid: str
    limit: int
    reserved: int = 0
    spent: int = 0

    def available(self) -> int:
        return self.limit - self.reserved - self.spent


@dataclass(frozen=True)
class Attempt:
    op: str
    peer: str
    grant: Grant
    target: str


class Broker:
    def __init__(
        self,
        store: VersionedStore,
        receiver: FakeReceiver,
        clock: VirtualClock | ElapsedClock | None = None,
        journal: Journal | None = None,
        vulnerabilities: Iterable[str] = (),
        db_path: str | Path = ":memory:",
        adapters: Mapping[str, Any] | None = None,
        http_client: http_tool.HttpClient | None = None,
        locker_backend=None,
    ) -> None:
        vulns = frozenset(vulnerabilities)
        if unknown := vulns - VULNERABILITIES:
            raise ValueError(f"unknown vulnerabilities: {sorted(unknown)}")
        self.store = store
        self.receiver = receiver
        self.clock = clock or VirtualClock()
        self.journal = journal or Journal()
        self.vulns = vulns
        self.limits = dict(DEFAULT_LIMITS)
        # Where each typed operation may be used: its definition's origins, plus any a lab adds.
        self.operation_origins = {n: set(d.origins) for n, d in typed.DEFINITIONS.items()}
        # Untrusted renderers by tool name. Each has render(request, files, decision_id) -> bytes.
        self.adapters: dict[str, Any] = dict(adapters or {})
        # The address mail is sent from. A real mail provider accepts only its account's own.
        self.mail_from = mail.FROM
        self.http = http_client or http_tool.HttpClient(
            follow_redirects="follow_redirects" in vulns,
            deadlines="no_effect_deadline" not in vulns)
        # One lock guards all broker state. Requests release it at pause points
        # and while waiting for a receiver, never while checking or committing.
        self.lock = threading.Lock()
        self._writing: set[str] = set()  # objects with a write between intent and publish
        self.db = sqlite3.connect(str(db_path), isolation_level=None, check_same_thread=False)
        self.db.execute("PRAGMA synchronous=FULL")
        backend = locker_backend or credential_store.lab_backend(db_path, vulns)
        self.schema = migrations.migrate(self.db, db_path, vulns, locker_backend=backend)
        self.locker = credential_store.Locker(self.db, backend, vulns)
        if any(m["version"] == 3 for m in self.schema["applied"]):
            # Remove retired plaintext from free pages of the active database.
            # Backups and storage-device snapshots remain the operator's concern.
            self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            self.db.execute("VACUUM")
        if self._meta("instance") is None:  # this state database's own name, made once
            self._set_meta("instance", secrets.token_hex(8))
        self.journal.bind(self.db)
        self.journal.clock = self.clock  # entries carry elapsed time and host UTC (D32-C1)
        self.accounts = account_store.Registry(self)
        self.root_requests = root_requests.Requests(self)
        self.account_changes = account_changes.Changes(self)
        self.objects = object_store.Ownership(self)
        self.mounts = mount_store.Mounts(self)
        self._load_clock()
        self.clock.listener = self._save_clock
        # Grants up to this number were ended by a restore's fence (D35-C3, step 57).
        self._restored_upto = (self._meta("restore") or {}).get("upto_gid", 0)
        self._peers: set[str] = set()
        # Devices revoked under the `forget_revocations` control: memory only.
        self._forgotten: set[str] = set()
        self._labels: dict[str, str] = {}  # a pending device's suggested label, memory only
        self._hooks: dict[str, list[Callable[[Attempt], None]]] = defaultdict(list)
        self._legacy_mail_account()
        self._discard_pending_devices()

    # ---- persistence helpers --------------------------------------------

    @contextmanager
    def _unlocked(self):
        """Let other requests run while this one waits (a hook or a receiver)."""
        self.lock.release()
        try:
            yield
        finally:
            self.lock.acquire()

    @contextmanager
    def _tx(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        self.db.execute("COMMIT")

    def _meta(self, key: str, default: Any = None) -> Any:
        row = self.db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return default if row is None else json.loads(row[0])

    def _set_meta(self, key: str, value: Any) -> None:
        self.db.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
                        (key, json.dumps(value)))

    def _next_gid(self) -> str:
        n = self._meta("gid_seq", 0) + 1
        self._set_meta("gid_seq", n)
        return f"g-{n}"

    def _load_clock(self) -> None:
        state = self._meta("clock")
        if state is not None:
            self.clock.restore(state)
            if "trust_wall_clock" in self.vulns:
                self.clock.certain = True
        self._save_clock()  # a real clock needs its starting point on disk at once

    def _save_clock(self) -> None:
        self._set_meta("clock", self.clock.snapshot())

    @_locked
    def save_clock(self) -> None:
        """Persist the clock now (a running gateway does this every few seconds)."""
        self._save_clock()

    def _grant(self, gid: str) -> Grant:
        return Grant.from_row(self.db.execute("SELECT * FROM grants WHERE gid = ?", (gid,)).fetchone())

    def _grant_by_token(self, token: str) -> Grant | None:
        if not isinstance(token, str):
            return None
        row = self.db.execute("SELECT * FROM grants WHERE token = ?", (token,)).fetchone()
        return None if row is None else Grant.from_row(row)

    def _insert_grant(self, g: Grant) -> None:
        self.db.execute(
            "INSERT INTO grants VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (g.gid, g.token, g.holder, g.parent, json.dumps(sorted(g.ops)),
             json.dumps(sorted(g.objects)), json.dumps(sorted(g.recipients)),
             g.expires_at, json.dumps(list(g.pools)), int(g.revoked), g.max_recipients,
             json.dumps(sorted(g.endpoints)),
             None if g.writes is None else json.dumps(sorted(g.writes)),
             json.dumps(dict(sorted(g.pins.items()))), json.dumps(sorted(g.accounts))))

    def _new_pool(self, pid: str, limit: int) -> None:
        self.db.execute("INSERT INTO pools (pid, lim) VALUES (?, ?)", (pid, limit))

    def _adjust_pools(self, pids: Iterable, reserved: int = 0, spent: int = 0) -> None:
        for pid, n in _weighted(pids):
            self.db.execute("UPDATE pools SET reserved = reserved + ?, spent = spent + ? WHERE pid = ?",
                            (reserved * n, spent * n, pid))

    def _send_row(self, key: tuple[str, str]) -> dict | None:
        row = self.db.execute(
            "SELECT fingerprint, recipient, status, decision, pools FROM sends WHERE root = ? AND idem = ?",
            key).fetchone()
        if row is None:
            return None
        return {"fingerprint": row[0], "recipient": row[1], "status": row[2],
                "decision": row[3], "pools": json.loads(row[4])}

    def _send_status(self, decision: str) -> str | None:
        row = self.db.execute("SELECT status FROM sends WHERE decision = ?", (decision,)).fetchone()
        return None if row is None else row[0]

    def _set_send_status(self, decision: str, status: str) -> None:
        self.db.execute("UPDATE sends SET status = ? WHERE decision = ?", (status, decision))

    # ---- trusted setup and harness control -------------------------------

    def register_peer(self, peer: str) -> None:
        self._peers.add(peer)

    def _known_peer(self, peer: str) -> bool:
        return (peer in self._peers or self._is_person(peer) or self.db.execute(
            "SELECT 1 FROM sessions WHERE peer = ?", (peer,)).fetchone() is not None)

    # ---- people, their devices, and remote sessions --------------------------
    #
    # All of it is in the database, so a restart forgets nothing: a paired
    # device keeps working, and a revoked one stays revoked. A person's first
    # key may come from the operator. Every later key needs a signed action on
    # one of the person's active devices, or recovery: the operator starts it,
    # it waits RECOVERY_WAIT of elapsed time, and any of the person's devices
    # can cancel it (D20).

    def _is_person(self, peer: str) -> bool:
        return self.db.execute("SELECT 1 FROM persons WHERE peer = ?",
                               (peer,)).fetchone() is not None

    def _require_person(self, peer: str, op: str) -> None:
        if not self._is_person(peer):
            self._deny("denied", "not_a_person", peer=peer, op=op)

    def _ever_enrolled(self, peer: str) -> bool:
        """Whether a key of this person's was ever active. A device that only waited for
        confirmation and never got it (pending, or discarded at a restart) doesn't count:
        a first key the operator never confirmed leaves the person with no key (D35(3))."""
        return self.db.execute("SELECT 1 FROM devices WHERE peer = ? AND status NOT IN ('pending', 'discarded')",
                               (peer,)).fetchone() is not None

    def _device(self, did) -> dict | None:
        if not isinstance(did, str):
            return None
        cur = self.db.execute("SELECT * FROM devices WHERE device = ?", (did,))
        row = cur.fetchone()
        return None if row is None else dict(zip([c[0] for c in cur.description], row))

    def _devices(self, peer: str, *, active: bool = True) -> list[dict]:
        cur = self.db.execute("SELECT * FROM devices WHERE peer = ? ORDER BY added_at, rowid",
                              (peer,))
        cols = [c[0] for c in cur.description]
        out = [dict(zip(cols, row)) for row in cur.fetchall()]
        return [d for d in out if self._device_active(d)] if active else out

    def _device_active(self, d: dict) -> bool:
        if d["status"] == "pending" and "pending_device_signs" in self.vulns:
            return True
        return d["status"] == "active" and d["device"] not in self._forgotten

    def _discard_pending_devices(self) -> None:
        """At startup: a device added but never confirmed is never revived (D33-C1)."""
        pending = [did for (did,) in self.db.execute("SELECT device FROM devices WHERE status = 'pending'")]
        if pending:
            with self._tx():
                for did in pending:
                    self.db.execute("UPDATE devices SET status = 'discarded' WHERE device = ?", (did,))
                    self.journal.record("person_key", protected=True, event="discarded", device=did,
                                        why="restart")

    def _pending_device(self, peer: str, did) -> dict | None:
        """A device of `peer` waiting for confirmation, still within its time."""
        d = self._device(did)
        if d is None or d["peer"] != peer or d["status"] != "pending":
            return None
        if self.clock.now() >= d["added_at"] + ENROLL_SECONDS:
            return None
        return d

    def _set_device_status(self, did: str, status: str) -> None:
        if "forget_revocations" in self.vulns:
            self._forgotten.add(did)  # kept only in memory: a restart brings the device back
            return
        self.db.execute("UPDATE devices SET status = ? WHERE device = ?", (status, did))

    def _add_device(self, peer: str, kind: str, key: bytes, added_by: str, *,
                    credential_id: str | None = None, rp_id: str | None = None,
                    origin: str | None = None, session_key: bytes | None = None,
                    status: str = "active") -> str:
        """Inside a transaction."""
        n = self._meta("device_seq", 0) + 1
        self._set_meta("device_seq", n)
        did = f"d-{n}"
        self.db.execute("INSERT OR IGNORE INTO persons (peer) VALUES (?)", (peer,))
        self.db.execute(
            "INSERT INTO devices (device, peer, kind, key, credential_id, rp_id, origin, "
            "session_key, added_at, added_by, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (did, peer, kind, key, credential_id, rp_id, origin, session_key, self.clock.now(),
             added_by, status))
        self.journal.record("person_key", protected=True, peer=peer,
                            event="enrolled" if status == "active" else status,
                            device=did, key_type=kind, added_by=added_by,
                            **({"fingerprint": key_fingerprint(key)} if status == "pending" else {}))
        return did

    @_locked
    def register_human(self, peer: str, public_key: bytes | None = None,
                       authority: dict | None = None) -> str | None:
        """Mark a peer as a person's surface, the only kind that can approve.

        With `public_key` (Ed25519, held on the person's device), enroll it
        and return its device ID; `authority` is as for a passkey. Without a
        key, the person can look but not decide.
        """
        self._peers.add(peer)
        if public_key is None:
            with self._tx():
                self.db.execute("INSERT OR IGNORE INTO persons (peer) VALUES (?)", (peer,))
            return None
        return self._enroll(peer, authority, "ed25519", public_key)

    @_locked
    def register_human_passkey(self, peer: str, public_key_spki: bytes, credential_id: str,
                               rp_id: str, origin: str, session_key: bytes | None = None,
                               authority: dict | None = None, operator_confirms: bool = False) -> str:
        """Enroll a passkey device (WebAuthn, ES256) and its session key. Returns its ID.

        `authority` is what allows it (D20): None for a person's first key,
        {"device": id} when one of their active devices signed for it, or
        {"recovery": id} once that recovery's waiting period has passed.
        `operator_confirms` (the portal's first keys, D35(3)): a first key waits
        until the operator confirms its fingerprint (`confirm_first_key`).
        """
        self._peers.add(peer)
        return self._enroll(peer, authority, "webauthn", public_key_spki,
                            credential_id=credential_id, rp_id=rp_id, origin=origin,
                            session_key=session_key, operator_confirms=operator_confirms)

    def _enroll(self, peer: str, authority: dict | None, kind: str, key: bytes, *,
                operator_confirms: bool = False, **kw) -> str:
        added_by = self._check_enrollment(peer, authority)
        # Under a person's own device's window, the new device waits for that person's
        # confirmation on an enrolled device (D33-C1). The operator's windows (a first key,
        # a recovery past its wait) enroll directly, as D20 allows, except a first key made
        # in the portal, which waits for the operator's yes to its fingerprint (D35(3)).
        if authority and "device" in authority and "enroll_without_existing_device" not in self.vulns:
            kw["status"] = "pending"
        if not authority and operator_confirms and "first_key_unconfirmed" not in self.vulns:
            kw["status"] = "pending"
        with self._tx():
            if authority and "recovery" in authority:
                rid = authority["recovery"]
                self.db.execute("UPDATE recoveries SET status = 'used' WHERE rid = ?", (rid,))
                self.journal.record("recovery", protected=True, peer=peer, recovery=rid,
                                    status="used")
            return self._add_device(peer, kind, key, added_by, **kw)

    def _check_enrollment(self, peer: str, authority: dict | None) -> str:
        """Who allows a new key for `peer`, or a denial."""
        if not authority:
            if self._ever_enrolled(peer) and "no_recovery_wait" not in self.vulns:
                self._deny("denied", "recovery_required", peer=peer, op="enroll")
            return "operator"
        if "device" in authority:
            d = self._device(authority["device"])
            if d is None or d["peer"] != peer or not self._device_active(d):
                self._deny("denied", "device_revoked", peer=peer, op="enroll")
            return d["device"]
        r = self._recovery(authority.get("recovery"))
        if r is None or r["peer"] != peer or r["status"] != "waiting":
            self._deny("denied", "recovery_closed", peer=peer, op="enroll")
        if not self.clock.certain:
            self._deny("unavailable", "clock_uncertain", peer=peer, op="enroll")
        # The wait counts only measured time; the lapse counts any estimate (clock.py).
        if self._waited() < r["ready_at"] and "no_recovery_wait" not in self.vulns:
            self._deny("denied", "recovery_waiting", peer=peer, op="enroll")
        if self.clock.now() >= r["lapses_at"]:
            self._deny("denied", "recovery_expired", peer=peer, op="enroll")
        return f"recovery:{r['rid']}"

    def _waited(self) -> float:
        """The clock that waits are counted on: measured time only (clock.py)."""
        return self.clock.now() if "estimated_waits" in self.vulns else self.clock.measured()

    def _recovery(self, rid) -> dict | None:
        if not isinstance(rid, str):
            return None
        row = self.db.execute("SELECT rid, peer, started_at, ready_at, lapses_at, status, "
                              "closed_by FROM recoveries WHERE rid = ?", (rid,)).fetchone()
        if row is None:
            return None
        return dict(zip(("rid", "peer", "started_at", "ready_at", "lapses_at", "status",
                         "closed_by"), row))

    @_locked
    def begin_enrollment(self, peer: str) -> dict:
        """The operator asks to enroll a new device for `peer`.

        A person's first key: open at once. Anyone else is recovering (D20):
        the first call starts the waiting period, later calls report it, and a
        call once it has passed opens enrollment. Returns a status, and the
        `authority` to enroll under when enrollment may open.
        """
        if not self._ever_enrolled(peer) or "no_recovery_wait" in self.vulns:
            return {"status": "open", "authority": None}
        now, measured = self.clock.now(), self._waited()
        row = self.db.execute("SELECT rid FROM recoveries WHERE peer = ? AND status = 'waiting' "
                              "ORDER BY started_at DESC LIMIT 1", (peer,)).fetchone()
        r = self._recovery(row[0]) if row else None
        if r is not None and now >= r["lapses_at"]:
            with self._tx():
                self.db.execute("UPDATE recoveries SET status = 'expired' WHERE rid = ?",
                                (r["rid"],))
                self.journal.record("recovery", protected=True, peer=peer, recovery=r["rid"],
                                    status="expired")
            r = None
        if r is None:
            with self._tx():
                n = self._meta("recovery_seq", 0) + 1
                self._set_meta("recovery_seq", n)
                rid = f"r-{n}"
                # ready_at is in measured time, lapses_at in deadline time (clock.py).
                self.db.execute(
                    "INSERT INTO recoveries VALUES (?, ?, ?, ?, ?, 'waiting', NULL)",
                    (rid, peer, now, measured + RECOVERY_WAIT,
                     now + RECOVERY_WAIT + RECOVERY_VALID))
                self.journal.record("recovery", protected=True, peer=peer, recovery=rid,
                                    status="started", wait=RECOVERY_WAIT)
            return {"status": "waiting", "recovery": rid, "ready_in": RECOVERY_WAIT}
        if not self.clock.certain:
            return {"status": "clock_uncertain", "recovery": r["rid"]}
        if measured < r["ready_at"]:
            return {"status": "waiting", "recovery": r["rid"],
                    "ready_in": r["ready_at"] - measured}
        return {"status": "ready", "recovery": r["rid"], "authority": {"recovery": r["rid"]}}

    def _verify_person(self, peer: str, message: bytes, signature, passkey) -> str | None:
        """The person's active device whose key signed `message`, if any."""
        for d in self._devices(peer):
            if d["kind"] == "ed25519":
                if isinstance(signature, bytes) and verify_signature(d["key"], message, signature):
                    return d["device"]
            elif isinstance(passkey, dict) and check_assertion(
                    d["key"], d["rp_id"], d["origin"], hashlib.sha256(message).digest(),
                    passkey.get("client_data_json", b""), passkey.get("authenticator_data", b""),
                    passkey.get("signature", b"")) is None:
                return d["device"]
        return None

    @_locked
    def device_status(self, did: str) -> dict | None:
        """A device's status and key fingerprint, for the one enrolling it."""
        d = self._device(did)
        if d is None:
            return None
        return {"device": did, "peer": d["peer"], "status": d["status"],
                "fingerprint": key_fingerprint(d["key"])}

    # ---- a first key made in the portal, confirmed by the operator (D35(3), step 55) ----

    @_locked
    def person_enrolled(self, peer: str) -> bool:
        """Whether this person ever had an active key (then a new one is recovery, D20)."""
        return self._ever_enrolled(peer)

    def _first_key_pending(self, peer: str, did) -> dict | None:
        d = self._pending_device(peer, did)
        if d is None or d["added_by"] != "operator":
            return None
        return d

    @_locked
    def first_keys_pending(self, peer: str) -> list[dict]:
        """First keys waiting for the operator's confirmation, with what the phone shows."""
        if self._ever_enrolled(peer):
            return []
        now = self.clock.now()
        return [{"device": d["device"], "fingerprint": key_fingerprint(d["key"]),
                 "label": self._labels.get(d["device"]),
                 "expires_in": max(0.0, d["added_at"] + ENROLL_SECONDS - now)}
                for d in self._devices(peer, active=False) if self._first_key_pending(peer, d["device"])]

    @_locked
    def confirm_first_key(self, peer: str, did: str, fingerprint: str) -> dict:
        """The operator's yes to a first key whose fingerprint they compared (D20, D35(3)).

        Only a key the operator's own window added, still waiting, for a person who has
        never had an active key, and only if `fingerprint` is the key's own."""
        op = "person.confirm"
        d = self._first_key_pending(peer, did)
        if d is None:
            self._deny("denied", "unknown_device", peer=peer, op=op)
        if self._ever_enrolled(peer):  # a key became active meanwhile: this is recovery now
            self._deny("denied", "recovery_required", peer=peer, op=op)
        if (not isinstance(fingerprint, str) or fingerprint != key_fingerprint(d["key"])) \
                and "first_key_any_fingerprint" not in self.vulns:
            self._deny("denied", "fingerprint_mismatch", peer=peer, op=op)
        with self._tx():
            self.db.execute("UPDATE devices SET status = 'active' WHERE device = ?", (did,))
            self._labels.pop(did, None)
            self.journal.record("person_key", protected=True, peer=peer, event="enrolled", device=did,
                                key_type=d["kind"], added_by="operator", confirmed_by="operator",
                                fingerprint=key_fingerprint(d["key"]))
        return {"person": peer, "device": did, "status": "active"}

    @_locked
    def decline_first_key(self, peer: str, did: str) -> dict:
        """The operator's no: the key is discarded now, so no later yes can confirm it."""
        d = self._first_key_pending(peer, did)
        if d is None:
            self._deny("denied", "unknown_device", peer=peer, op="person.decline")
        with self._tx():
            self.db.execute("UPDATE devices SET status = 'discarded' WHERE device = ?", (did,))
            self._labels.pop(did, None)
            self.journal.record("person_key", protected=True, peer=peer, event="discarded", device=did,
                                why="operator declined")
        return {"person": peer, "device": did, "status": "discarded"}

    @_locked
    def label_pending(self, did: str, label: str) -> None:
        """Remember a pending device's suggested label (untrusted, memory only)."""
        self._labels[did] = label

    @_locked
    def person_challenge(self, peer: str, action: str, target: str = "") -> dict:
        """Start an action a person signs on one of their devices (see PERSON_ACTIONS)."""
        op = "person.challenge"
        self._require_person(peer, op)
        if action not in PERSON_ACTIONS or not isinstance(target, str):
            self._deny("malformed", "schema", peer=peer, op=op)
        if action == "share_object":  # sign one exact form of the share
            spec = self.objects.parse_spec(target)
            target = object_store.canonical(spec) if spec is not None else target
        if action == "invite_agent" and target.startswith("{"):  # likewise, with its first access
            target = self._invite_target(peer, target, op)
        self._check_action_target(peer, action, target, op)
        nonce = secrets.token_urlsafe(18)
        expires_at = self.clock.now() + ACTION_TTL
        with self._tx():
            self.db.execute("INSERT INTO person_actions VALUES (?, ?, ?, ?, ?, 0)",
                            (nonce, peer, action, target, expires_at))
        return {"nonce": nonce, "action": action, "target": target,
                "display": self._action_display(peer, action, target), "expires_in": ACTION_TTL}

    def _check_action_target(self, peer: str, action: str, target: str, op: str) -> None:
        if action == "revoke_root":
            row = self.db.execute("SELECT holder,parent,revoked FROM grants WHERE gid=?", (target,)).fetchone()
            if row is None or row[0] != peer or row[1] is not None or row[2]:
                self._deny("denied", "unknown_root", peer=peer, op=op)
        if action == "revoke_all_roots":
            listed = self._roots_listed(target)
            live = {g["grant"] for g in self._live_roots(peer)}
            if not listed or not set(listed) <= live:
                self._deny("denied", "unknown_root", peer=peer, op=op)
        if action == "share_object":
            self.objects.check_share_target(peer, target, op)
        if action == "revoke_share":
            self.objects.check_revoke_target(peer, target, op)
        if action == "pair" and target != "":
            self._deny("malformed", "schema", peer=peer, op=op)
        if action == "invite_agent":
            name, access = self._invite_parts(target)
            if name is None:
                self._deny("malformed", "schema", peer=peer, op=op)
            if not self._name_free(name):
                self._deny("denied", "name_taken", peer=peer, op=op)
            if access is not None:  # what a request for it would be held to, before offering it
                self.root_requests.check(peer, peer, access)
        if action == "remove_agent" and not self._agent_of(peer, target):
            self._deny("denied", "unknown_agent", peer=peer, op=op)
        if action == "replace_key":
            try:
                ok = len(base64.b64decode(target, validate=True)) == 32
            except binascii.Error:
                ok = False
            if not ok:
                self._deny("malformed", "schema", peer=peer, op=op)
        if action == "revoke_device":
            d = self._device(target)
            if d is None or d["peer"] != peer or not self._device_active(d):
                self._deny("denied", "unknown_device", peer=peer, op=op)
        if action == "cancel_recovery":
            r = self._recovery(target)
            if r is None or r["peer"] != peer or r["status"] != "waiting":
                self._deny("denied", "unknown_recovery", peer=peer, op=op)
        if action == "confirm_device" and self._pending_device(peer, target) is None:
            self._deny("denied", "unknown_device", peer=peer, op=op)

    @staticmethod
    def _invite_parts(target: str) -> tuple[str | None, dict | None]:
        """An `invite_agent` target's agent name and first access; no name if it's malformed."""
        name, access = target, None
        if target.startswith("{"):
            try:
                value = json.loads(target)
            except ValueError:
                return None, None
            if set(value) != {"agent", "access"} or not isinstance(value["access"], dict):
                return None, None
            name, access = value["agent"], value["access"]
        if not isinstance(name, str) or not PEER_NAME.fullmatch(name):
            return None, None
        return name, access

    def _invite_target(self, peer: str, target: str, op: str) -> str:
        """The one exact form of an `invite_agent` target that names a first access."""
        name, access = self._invite_parts(target)
        if name is None:
            self._deny("malformed", "schema", peer=peer, op=op)
        return root_requests.canonical({"agent": name, "access": self.root_requests.scope(peer, peer, access)})

    def _agent_of(self, peer: str, name: str) -> bool:
        """Whether `name` is connected now, by an invitation under one of this person's roots."""
        row = self.db.execute("SELECT key FROM sessions WHERE peer = ?", (name,)).fetchone()
        if row is None:
            return False
        inviter = self.db.execute("SELECT inviter FROM invites WHERE peer = ? AND status = 'redeemed' AND "
                                  "redeemed_key = ?", (name, hashlib.sha256(row[0]).hexdigest())).fetchone()
        if inviter is None:
            return False
        return self._chain(self._grant(inviter[0]))[0].holder == peer or "remove_any_agent" in self.vulns

    def _remove_agent(self, peer: str, name: str, signer: str) -> list[str]:
        """Inside a transaction: end the agent's session, and everything it holds from this person.
        Returns the grants ended. What another person signed for it is theirs: useless without a session,
        and ended if a new agent takes the name (`_end_old_grants`)."""
        if "remove_keeps_session" not in self.vulns:
            self._end_session(name)
            self._peers.discard(name)
        ended = []
        if "remove_keeps_grants" not in self.vulns:
            asked = {v["root"] for (body,) in self.db.execute(
                "SELECT body FROM root_requests WHERE requester = ?", (name,))
                if (v := json.loads(body))["person"] == peer and v["status"] == "approved"}
            held = [gid for (gid,) in self.db.execute(
                "SELECT gid FROM grants WHERE holder = ? AND revoked = 0 ORDER BY rowid", (name,))
                if self._chain(self._grant(gid))[0].holder == peer]
            for gid in [*sorted(asked), *held]:
                if self._lost_authority(self._grant(gid)) is None:
                    self.db.execute("UPDATE grants SET revoked = 1 WHERE gid = ?", (gid,))
                    self.journal.record("revoke", protected=True, grant=gid, by=peer, device=signer)
                    ended.append(gid)
        self.root_requests.withdraw(name, peer)
        return ended

    def _live_roots(self, peer: str) -> list[dict]:
        out = []
        for row in self.db.execute("SELECT * FROM grants WHERE holder = ? AND parent IS NULL ORDER BY rowid",
                                   (peer,)).fetchall():
            g = Grant.from_row(row)
            if self._lost_authority(g) is None:
                out.append({"grant": g.gid, **g.bounds()})
        return out

    @staticmethod
    def _roots_listed(target) -> list[str] | None:
        """`revoke_all_roots`'s target: the exact, sorted list of root grant IDs it names."""
        try:
            listed = json.loads(target)
        except (TypeError, ValueError):
            return None
        if (not isinstance(listed, list) or not all(isinstance(g, str) for g in listed)
                or listed != sorted(set(listed)) or target != json.dumps(listed, separators=(",", ":"))):
            return None
        return listed

    @_locked
    def all_roots_target(self, peer: str) -> str:
        """The target naming every live root grant a person holds, for `revoke_all_roots`."""
        return json.dumps(sorted(g["grant"] for g in self._live_roots(peer)), separators=(",", ":"))

    def _action_display(self, peer: str, action: str, target: str) -> str:
        if action == "revoke_all_roots":
            listed = self._roots_listed(target)
            return (f"Stop everything for {peer}: revoke these {len(listed)} root grants and every delegate under them?\n"
                    + "".join(f"  {gid}\n" for gid in listed)
                    + "Only these are revoked. Held effects remain held.")
        if action == "revoke_root":
            return f"Revoke root grant {target} for {peer}? Every delegate loses its authority. Held effects remain held."
        if action == "share_object":
            return self.objects.share_display(peer, target)
        if action == "revoke_share":
            return self.objects.revoke_display(peer, target)
        if action == "pair":
            return f"Add a new device for {peer}? A pairing code will be shown here."
        if action == "invite_agent":
            name, access = self._invite_parts(target)
            return (f"Connect a new agent named {name} for {peer}?\n\n"
                    f"An invitation code, valid once for {INVITE_TTL / 60:.0f} minutes, will be shown here. "
                    "Whoever uses it first connects as this agent.\n\n"
                    "The agent gets no authority. It can only ask you for some, "
                    "and you sign each request on its own."
                    + ("" if access is None else
                       "\n\nIt will first ask you for:\n" + display.first_access(access)))
        if action == "remove_agent":
            return (f"Remove agent {target} from {peer}?\n\n"
                    "It is disconnected and can't sign in or ask for anything again. Everything you signed for it "
                    "ends, and so does anything it passed on. What someone else signed for it stops working too.\n\n"
                    "What it already did stays done, and held effects remain held. To use an agent there again, "
                    "connect it as a new one.")
        if action == "replace_key":
            return f"Replace the key on this device for {peer}?"
        if action == "revoke_device":
            d = self._device(target)
            last = [x["device"] for x in self._devices(peer)] == [target]
            return (f"Remove device {target} ({d['kind']}, added by {d['added_by']}) from {peer}? "
                    "Approvals it gave that haven't been used yet are voided."
                    + (" This is your last device. Adding another will need recovery (72 hours)." if last else ""))
        if action == "confirm_device":
            d = self._device(target)
            label = self._labels.get(target)
            named = f', which calls itself "{label}"' if label else ""
            return (f"Add device {target} ({d['kind']}{named}) to {peer}?\n\n"
                    f"Key fingerprint: {key_fingerprint(d['key'])}\n\n"
                    "Confirm only if the new device shows exactly this fingerprint. "
                    "Once added, it can sign in, approve and act for you.")
        r = self._recovery(target)
        return (f"Cancel recovery {target}? Someone asked the operator to add a device for "
                f"{peer}; it would be ready in {max(0.0, r['ready_at'] - self._waited()):.0f} s.")

    @_locked
    def person_act(self, peer: str, nonce: str, signature: bytes | None = None,
                   passkey: dict | None = None) -> dict:
        """Carry out an action the person signed on one of their active devices."""
        op = "person.act"
        self._require_person(peer, op)
        row = self.db.execute("SELECT peer, action, target, expires_at, used "
                              "FROM person_actions WHERE nonce = ?",
                              (nonce if isinstance(nonce, str) else "",)).fetchone()
        if row is None or row[0] != peer:
            self._deny("denied", "unknown_action", peer=peer, op=op)
        _, action, target, expires_at, used = row
        if "unsigned_person_action" in self.vulns or (action == "revoke_root" and "root_unsigned_revoke" in self.vulns):
            active = self._devices(peer)
            signer = active[0]["device"] if active else None
        else:
            signer = self._verify_person(peer, person_message(peer, nonce, action, target),
                                         signature, passkey)
        if signer is None:
            self._deny("denied", "bad_signature", peer=peer, op=op)
        if used:
            self._deny("conflict", "action_used", peer=peer, op=op)
        if self.clock.now() >= expires_at:
            self._deny("denied", "action_expired", peer=peer, op=op)
        self._check_action_target(peer, action, target, op)  # still true now
        result: dict = {"action": action, "target": target, "device": signer}
        with self._tx():
            self.db.execute("UPDATE person_actions SET used = 1 WHERE nonce = ?", (nonce,))
            if action == "pair":
                result["authority"] = {"device": signer}
            elif action == "invite_agent":
                result["invitation"] = self._invite_agent(peer, target, signer)
            elif action == "remove_agent":
                result["ended"] = self._remove_agent(peer, target, signer)
            elif action == "replace_key":
                self._set_device_status(signer, "retired")
                result["new_device"] = self._add_device(
                    peer, "ed25519", base64.b64decode(target), signer)
            elif action == "revoke_device":
                self._set_device_status(target, "revoked")
                result["voided"] = self._void_decided_by({target})
            elif action == "revoke_root":
                self.db.execute("UPDATE grants SET revoked=1 WHERE gid=?", (target,))
                self.journal.record("revoke", protected=True, grant=target, by=peer, device=signer)
            elif action == "revoke_all_roots":
                listed = self._roots_listed(target)
                if "portal_stop_widens" in self.vulns:
                    listed = [g["grant"] for g in self._live_roots(peer)]
                for gid in listed:
                    self.db.execute("UPDATE grants SET revoked=1 WHERE gid=?", (gid,))
                    self.journal.record("revoke", protected=True, grant=gid, by=peer, device=signer)
                result["revoked"] = listed
            elif action == "confirm_device":
                self.db.execute("UPDATE devices SET status = 'active' WHERE device = ?", (target,))
                self._labels.pop(target, None)
            elif action == "share_object":
                result["share"] = self.objects.create_share(peer, target, signer)
            elif action == "revoke_share":
                self.objects.revoke_share(peer, target, signer)
            else:
                self.db.execute("UPDATE recoveries SET status = 'cancelled', closed_by = ? "
                                "WHERE rid = ?", (signer, target))
            self.journal.record("person_action", protected=True, peer=peer, action=action,
                                target=target, device=signer)
        return result

    def _invite_agent(self, peer: str, target: str, signer: str) -> dict:
        """Inside a transaction: a person's signed `invite_agent` (D35-C2, step 56).

        A short root of the person's own holding only `derive`, with nothing to
        spend and ending with the invitation, and under it a single-use
        invitation with zero operations. The agent's real scope is a root
        request the person signs on its own (D28-C2). A first access picked with
        the name is only kept with the invitation and handed on in it, for the
        agent to ask for: it grants nothing (D36(5), step 66).
        """
        name, access = self._invite_parts(target)
        lifetime = INVITE_TTL * (24 * 7 if "invite_root_lingers" in self.vulns else 1)
        scope = {"ops": ["derive"], "objects": [], "recipients": [], "endpoints": [], "accounts": [],
                 "writes": None, "pins": {}, "expires_in": lifetime, "budget": 0, "max_recipients": None}
        value = {"person": peer, "requester": peer, "scope": scope}
        self.root_requests.issue(value)
        root = self._grant(value["root"])
        ops = ["derive"] if "invite_agent_authority" in self.vulns else []
        bounds = {"ops": ops, "objects": [], "recipients": [], "endpoints": [], "writes": None, "pins": {},
                  "expires_at": root.expires_at, "max_sends": None, "max_recipients": None, "accounts": [],
                  **({} if access is None else {"first_access": access})}
        self.journal.record("agent_root", protected=True, person=peer, root=root.gid, device=signer,
                            expires_in=lifetime)
        return {**self._insert_invite(root, name, bounds, INVITE_TTL), "root": root.gid, "person": peer,
                **({} if access is None else {"access": access})}

    def _insert_invite(self, parent: Grant, name: str, bounds: dict, invite_seconds: float) -> dict:
        """Inside a transaction: record an invitation and return it with its one-time code."""
        code = "pi_" + secrets.token_urlsafe(24)  # never starts with "-": safe on a command line
        n = self._meta("invite_seq", 0) + 1
        self._set_meta("invite_seq", n)
        iid = f"i-{n}"
        self.db.execute("INSERT INTO invites VALUES (?, ?, ?, ?, ?, ?, 'pending', NULL)",
                        (iid, hashlib.sha256(code.encode()).hexdigest(), parent.gid, name,
                         json.dumps(bounds), self.clock.now() + invite_seconds))
        self.journal.record("invite", invite=iid, inviter=parent.gid, peer=name, bounds=bounds)
        return {"invite": iid, "code": code, "peer": name, "expires_in": invite_seconds}

    @_locked
    def restore_notice(self) -> dict | None:
        """After a restore made without the state it replaced: when its snapshot was taken (D35-C3)."""
        r = self._meta("restore")
        return {"snapshot_utc": r["snapshot_utc"]} if r and r.get("previous_lost") else None

    @_locked
    def agents_mine(self, peer: str) -> dict:
        """The agents a person admitted, and the roots they hold from them (step 56). Read-only."""
        self._require_person(peer, "agent.mine")
        now = self.clock.now()
        invites = []
        for iid, inviter, name, expires_at, status, used_by in self.db.execute(
                "SELECT iid, inviter, peer, expires_at, status, redeemed_key FROM invites ORDER BY rowid").fetchall():
            parent = self._grant(inviter)
            if self._chain(parent)[0].holder != peer:
                continue
            if status == "pending" and (now >= expires_at or self._lost_authority(parent) is not None):
                status = "expired"
            if status == "redeemed":
                row = self.db.execute("SELECT key FROM sessions WHERE peer = ?", (name,)).fetchone()
                if row is None or hashlib.sha256(row[0]).hexdigest() != used_by:
                    status = "removed"  # disconnected since, perhaps with a new agent of that name
            invites.append({"invite": iid, "agent": name, "status": status,
                            **({"expires_in": expires_at - now} if status == "pending" else {})})
        grants = []
        for rid, body in self.db.execute("SELECT request, body FROM root_requests ORDER BY rowid").fetchall():
            v = json.loads(body)
            if v["person"] != peer or v["requester"] == peer or v.get("status") != "approved":
                continue
            g = self._grant(v["grant"])
            if self._lost_authority(g) is None:
                grants.append({"agent": v["requester"], "root": v["root"], "request": rid,
                               "ops": sorted(g.ops), "expires_in": g.expires_at - now})
        return {"invitations": invites, "grants": grants}

    def _void_decided_by(self, devices: set[str]) -> int:
        """Inside a transaction: void approved, unused approvals these devices decided."""
        voided = [aid for aid, by in self.db.execute(
            "SELECT aid, decided_by FROM approvals WHERE status = 'approved'").fetchall()
            if by in devices]
        for aid in voided:
            self.db.execute("UPDATE approvals SET status = 'voided' WHERE aid = ?", (aid,))
        return len(voided)

    @_locked
    def revoke_human_key(self, peer: str) -> int:
        """Every key a person has may be lost or stolen (the operator acts): stop their
        decisions until a new key is enrolled (which is now recovery, D20), and void
        what they approved that hasn't been used yet. Returns how many were voided."""
        if not self._is_person(peer):
            raise KeyError(peer)
        devices = [d["device"] for d in self._devices(peer)]
        voided = [aid for aid, approver in self.db.execute(
            "SELECT aid, approver FROM approvals WHERE status = 'approved'").fetchall()
            if self._grant(approver).holder == peer]
        with self._tx():
            for did in devices:
                self._set_device_status(did, "revoked")
            for aid in voided:
                self.db.execute("UPDATE approvals SET status = 'voided' WHERE aid = ?", (aid,))
            self.journal.record("person_key", protected=True, peer=peer, event="revoked",
                                devices=devices, voided=voided)
        return len(voided)

    @_locked
    def device_list(self, peer: str, current: str | None = None) -> dict:
        """A person's devices, and any recovery waiting on them."""
        self._require_person(peer, "device.list")
        now = self.clock.now()
        devices = [{"device": d["device"], "kind": d["kind"], "added_by": d["added_by"],
                    "status": ("expired" if d["status"] == "pending" and not self._pending_device(peer, d["device"])
                               else d["status"] if self._device_active(d) or d["status"] != "active"
                               else "revoked"), "current": d["device"] == current,
                    **({"fingerprint": key_fingerprint(d["key"]), "label": self._labels.get(d["device"])}
                       if self._pending_device(peer, d["device"]) else {})}
                   for d in self._devices(peer, active=False)]
        measured = self._waited()
        recoveries = [{"recovery": rid, "ready_in": max(0.0, ready_at - measured)}
                      for rid, ready_at in self.db.execute(
                          "SELECT rid, ready_at FROM recoveries WHERE peer = ? AND "
                          "status = 'waiting'", (peer,))]
        return {"devices": devices, "recoveries": recoveries}

    @_locked
    def device_peer(self, did: str) -> str | None:
        d = self._device(did)
        return None if d is None else d["peer"]

    # ---- the portal's sign-in (D33): a passkey bound to the portal's own origin ----

    @_locked
    def portal_signin(self, credential_id, challenge: bytes, passkey: dict, *,
                      rp_id: str | None, origin: str | None) -> tuple[str, str] | None:
        """The person and device whose portal passkey signed `challenge`, or None.

        Only an active passkey device enrolled for exactly this relying party
        and origin counts. `rp_id`/`origin` None (a vulnerable portal only)
        accepts a passkey on whatever origin it was enrolled for. Failures are
        not journaled: anyone may try, and must not grow the journal (D32-C1).
        """
        if not isinstance(credential_id, str) or not credential_id:
            return None
        cur = self.db.execute("SELECT * FROM devices WHERE credential_id = ? AND kind = 'webauthn' "
                              "ORDER BY rowid", (credential_id,))
        cols = [c[0] for c in cur.description]
        for d in (dict(zip(cols, row)) for row in cur.fetchall()):
            if not self._device_active(d) or not self._is_person(d["peer"]):
                continue
            want_rp, want_origin = rp_id or d["rp_id"], origin or d["origin"]
            if (d["rp_id"], d["origin"]) != (want_rp, want_origin):
                continue
            if check_assertion(d["key"], want_rp, want_origin, challenge,
                               passkey.get("client_data_json", b""), passkey.get("authenticator_data", b""),
                               passkey.get("signature", b"")) is None:
                with self._tx():
                    self.journal.record("portal", peer=d["peer"], event="signin", device=d["device"])
                return d["peer"], d["device"]
        return None

    # ---- Web Push subscriptions (D33-C2): one per device, ending with it ----

    @_locked
    def push_subscribe(self, peer: str, did: str, endpoint: str, p256dh: bytes, auth: bytes) -> None:
        """A signed-in device's push subscription (the portal checked the endpoint and keys)."""
        d = self._device(did)
        if d is None or d["peer"] != peer or not self._device_active(d):
            self._deny("denied", "unknown_device", peer=peer, op="push.subscribe")
        host = urlparse(endpoint).hostname
        with self._tx():
            self.db.execute("INSERT OR REPLACE INTO push_subscriptions VALUES (?, ?, ?, ?, ?, ?)",
                            (did, peer, endpoint, p256dh, auth, self.clock.now()))
            self.journal.record("push", peer=peer, device=did, event="subscribed", host=host)

    @_locked
    def push_unsubscribe(self, peer: str, did: str) -> bool:
        with self._tx():
            gone = self.db.execute("DELETE FROM push_subscriptions WHERE device = ? AND peer = ?",
                                   (did, peer)).rowcount
            if gone:
                self.journal.record("push", peer=peer, device=did, event="unsubscribed")
        return bool(gone)

    @_locked
    def push_subscribed(self, did: str) -> bool:
        return self.db.execute("SELECT 1 FROM push_subscriptions WHERE device = ?", (did,)).fetchone() is not None

    @_locked
    def push_drop(self, did: str, endpoint: str, why: str) -> None:
        """End a subscription the push service no longer knows, or whose device has ended."""
        with self._tx():
            gone = self.db.execute("DELETE FROM push_subscriptions WHERE device = ? AND endpoint = ?",
                                   (did, endpoint)).rowcount
            if gone:
                self.journal.record("push", device=did, event="dropped", why=why)

    @_locked
    def push_subscriptions(self, *, drop_inactive: bool = True) -> list[dict]:
        """Subscriptions to send to. Those whose device is no longer active end here."""
        rows = self.db.execute("SELECT device, peer, endpoint, p256dh, auth FROM push_subscriptions "
                               "ORDER BY created_at, device").fetchall()
        out = []
        for did, peer, endpoint, p256dh, auth in rows:
            d = self._device(did)
            live = d is not None and d["peer"] == peer and self._device_active(d) and self._is_person(peer)
            if not live and drop_inactive:
                with self._tx():
                    self.db.execute("DELETE FROM push_subscriptions WHERE device = ?", (did,))
                    self.journal.record("push", peer=peer, device=did, event="dropped",
                                        why="device no longer active")
                continue
            out.append({"device": did, "peer": peer, "endpoint": endpoint, "p256dh": p256dh, "auth": auth})
        return out

    @_locked
    def portal_device_signed(self, peer: str, did: str, message: bytes, passkey: dict) -> bool:
        """Whether this one device (a portal session's) signed `message` (D33-C3(2))."""
        d = self._device(did)
        if d is None or d["peer"] != peer or not self._device_active(d) or d["kind"] != "webauthn":
            return False
        return check_assertion(d["key"], d["rp_id"], d["origin"], hashlib.sha256(message).digest(),
                               passkey.get("client_data_json", b""), passkey.get("authenticator_data", b""),
                               passkey.get("signature", b"")) is None

    @_locked
    def device_credential(self, did: str) -> str | None:
        d = self._device(did)
        return None if d is None else d["credential_id"]

    @_locked
    def portal_device_live(self, peer: str, did: str) -> bool:
        """Whether a portal session's device is still one of the person's active devices."""
        d = self._device(did)
        return d is not None and d["peer"] == peer and self._device_active(d) and self._is_person(peer)

    @_locked
    def register_session(self, peer: str, public_key: bytes) -> None:
        """A remote agent session's key (not a person's device)."""
        self._peers.add(peer)
        with self._tx():
            self.db.execute("INSERT OR REPLACE INTO sessions (peer, key) VALUES (?, ?)",
                            (peer, public_key))

    @_locked
    def revoke_session(self, peer: str) -> None:
        with self._tx():
            self._end_session(peer)

    def _end_session(self, name: str) -> None:
        """Inside a transaction: an agent's session is over, and so is the invitation it came by."""
        self.db.execute("DELETE FROM sessions WHERE peer = ?", (name,))
        self._retire_invites(name)

    def _retire_invites(self, name: str) -> None:
        """Inside a transaction: the used invitations of this name say nothing about who admitted a later
        session, even one with the same key."""
        if "old_invite_owns_agent" not in self.vulns:
            self.db.execute("UPDATE invites SET status = 'removed' WHERE peer = ? AND status = 'redeemed'", (name,))

    def _end_old_grants(self, name: str, by: str) -> None:
        """Inside a transaction: a new agent takes this name, and gets nothing an earlier one held,
        whoever signed it. Their own roots stay theirs; only the grants to this name end."""
        if self.vulns & {"reused_name_keeps_grants", "invite_claims_names"}:  # the latter takes a name in use
            return
        for (gid,) in self.db.execute("SELECT gid FROM grants WHERE holder = ? AND revoked = 0 ORDER BY rowid",
                                      (name,)).fetchall():
            if self._lost_authority(self._grant(gid)) is None:
                self.db.execute("UPDATE grants SET revoked = 1 WHERE gid = ?", (gid,))
                self.journal.record("revoke", protected=True, grant=gid, by=by, why="name_reused")

    @_locked
    def session_keys(self, peer: str) -> list[tuple[str | None, bytes]]:
        """Keys that may sign as `peer`: each active paired device's, and a session's."""
        keys = [(d["device"], d["session_key"]) for d in self._devices(peer) if d["session_key"]]
        row = self.db.execute("SELECT key FROM sessions WHERE peer = ?", (peer,)).fetchone()
        if row is not None:
            keys.append((None, row[0]))
        return keys

    @_locked
    def root_handles(self, peer: str) -> list[dict]:
        """The live root grants a person holds, for their paired device."""
        return self._root_handles(peer)

    def _root_handles(self, peer: str) -> list[dict]:
        rows = self.db.execute("SELECT * FROM grants WHERE holder = ? AND parent IS NULL",
                               (peer,)).fetchall()
        out = []
        for row in rows:
            g = Grant.from_row(row)
            if self._lost_authority(g) is None:
                out.append({"handle": g.token, **g.bounds()})
        return out

    def on(self, point: str, fn: Callable[[Attempt], None]) -> None:
        """Run `fn` when an attempt reaches `point` (see the module docstring)."""
        self._hooks[point].append(fn)

    @_locked
    def issue_root(
        self,
        holder: str,
        *,
        ops: Iterable[str],
        objects: Iterable[str] = (),
        recipients: Iterable[str] = (),
        expires_in: float,
        pools: Mapping[str, int] | None = None,
        max_recipients: int | None = None,
        endpoints: Iterable[str] = (),
        writes: Iterable[str] | None = None,
        pins: Mapping[str, int] | None = None,
        accounts: Iterable[str] = (),
        max_reads: int | None = None,
        operations: Iterable[dict] = (),
        spend: Mapping[str, int] | None = None,
    ) -> str:
        """Issue a root handle, standing in for an owner-signed rule.

        Pool IDs come from policy. Issuing again under the same pool ID
        shares the pool; repeated issuance never resets a budget.
        """
        ops = frozenset(ops)
        if not ops <= OPS:
            raise ValueError(f"unknown operations: {sorted(ops - OPS)}")
        endpoints = frozenset(endpoints)
        for e in endpoints:
            http_tool.parse_endpoint(e)  # raises on a malformed endpoint
        recipients = frozenset(recipients)
        if any(mail.is_pattern(r) for r in recipients) and "envelope_operator_patterns" not in self.vulns:
            raise ValueError("domain patterns need a person's envelope; interim issuance names addresses only")
        accounts = self._account_names(None, accounts, holder, holder, "root.issue")
        try:
            operations = typed.canonical_entries(list(operations), self._origins_for)
            spend = typed.spend_pools(spend or {})
        except typed.OpError as exc:
            raise ValueError(exc.reason) from None
        self.register_peer(holder)
        with self._tx():
            for pid, limit in (pools or {}).items():
                existing = self.pool_or_none(pid)
                if existing is None:
                    self._new_pool(pid, limit)
                elif existing.limit != limit:
                    raise ValueError(f"pool {pid} already has limit {existing.limit}")
            grant = Grant(self._next_gid(), _new_token(), holder, None, ops, frozenset(objects),
                          frozenset(recipients), self.clock.now() + expires_in,
                          tuple((pools or {}).keys()), max_recipients=max_recipients,
                          endpoints=endpoints, writes=None if writes is None else frozenset(writes),
                          pins=dict(pins or {}), accounts=accounts)
            self._insert_grant(grant)
            self._new_read_pool(grant.gid, (), max_reads)
            self._new_typed(grant.gid, operations, (), spend)
        return grant.token

    @_locked
    def revoke_grant(self, token: str) -> None:
        """Trusted revocation, as by the owner or the delegator's workflow."""
        grant = self._grant_by_token(token)
        with self._tx():
            self.db.execute("UPDATE grants SET revoked = 1 WHERE gid = ?", (grant.gid,))
            self.journal.record("revoke", protected=True, grant=grant.gid, by="trusted")

    @_locked
    def pool(self, pid: str) -> Pool:
        return self._pool(pid)

    def _pool(self, pid: str) -> Pool:
        p = self.pool_or_none(pid)
        if p is None:
            raise KeyError(pid)
        return p

    def pool_or_none(self, pid: str) -> Pool | None:
        row = self.db.execute("SELECT pid, lim, reserved, spent FROM pools WHERE pid = ?", (pid,)).fetchone()
        return None if row is None else Pool(*row)

    @_locked
    def grant_id(self, token: str) -> str:
        return self._grant_by_token(token).gid

    # ---- protocol operations --------------------------------------------

    @_locked
    def derive(
        self,
        peer: str,
        token: str,
        *,
        for_peer: str,
        ops: Iterable[str],
        objects: Iterable[str] = (),
        recipients: Iterable[str] = (),
        expires_in: float,
        max_sends: int | None = None,
        max_recipients: int | None = None,
        endpoints: Iterable[str] = (),
        writes: Iterable[str] | None = None,
        pins: Mapping[str, int] | None = None,
        idem: str | None = None,
        accounts: Iterable[str] | None = None,
        max_reads: int | None = None,
        operations: Iterable[dict] | None = None,
        spend: Mapping[str, int] | None = None,
    ) -> str:
        parent = self._grant_for(peer, token, "derive")
        command = self._command(parent, peer, "derive", idem, lambda: [
            for_peer, sorted(ops), sorted(objects), sorted(recipients), expires_in, max_sends,
            max_recipients, sorted(endpoints), None if writes is None else sorted(writes),
            dict(sorted((pins or {}).items()))] + ([sorted(accounts)] if accounts is not None else [])
            + ([["max_reads", max_reads]] if max_reads is not None else [])
            + ([["operations", operations]] if operations is not None else [])
            + ([["spend", spend]] if spend is not None else []))
        if command and command.get("result") is not None:
            return command["result"]["handle"]
        if not self._known_peer(for_peer):
            self._deny("denied", "unknown_peer", peer=peer, op="derive")
        ops, objects, recipients = frozenset(ops), frozenset(objects), frozenset(recipients)
        endpoints = frozenset(endpoints)
        expires_at = self.clock.now() + expires_in
        accounts = self._account_names(parent, accounts, self.accounts.person(parent), peer, "derive")
        writes, pins = self._view(parent, objects, writes, pins, peer, "derive")
        operations, spend = self._typed_args(parent, operations, spend, peer, "derive")
        self._check_narrower(parent, peer, "derive", ops, objects, recipients, expires_at,
                             max_sends, max_recipients, endpoints, writes, pins, max_reads, operations)
        with self._tx():
            child = self._insert_child(parent, for_peer, ops, objects, recipients, expires_at,
                                       max_sends, max_recipients, endpoints, writes, pins, accounts,
                                       max_reads, operations, spend)
            self._record_command(command, {"handle": child.token})
            return child.token

    def _command(self, grant: Grant, peer: str, op: str, idem, fields) -> dict | None:
        """An issuance's operation ID: the earlier result for the same request, or a slot.

        IDs belong to the root lineage. The fingerprint names the issuing grant
        and every argument, so the same ID from another grant, or with other
        arguments, is a mismatch rather than a copy of someone else's result.
        """
        if idem is None:
            return None
        if not isinstance(idem, str) or not 1 <= len(idem) <= 200:
            self._deny("malformed", "schema", peer=peer, op=op, grant=grant.gid)
        try:
            fields = fields()  # computed only when there's an ID to bind
        except (TypeError, AttributeError):
            self._deny("malformed", "schema", peer=peer, op=op, grant=grant.gid)
        issuer = None if "idem_any_parent" in self.vulns else grant.gid
        fingerprint = hashlib.sha256(json.dumps([op, issuer, fields], default=str)
                                     .encode()).hexdigest()
        root = self._chain(grant)[0].gid
        row = self.db.execute("SELECT op, fingerprint, result FROM command_ops "
                              "WHERE root = ? AND idem = ?", (root, idem)).fetchone()
        if row is not None:
            if (row[0], row[1]) != (op, fingerprint):
                self._deny("conflict", "replay_mismatch", peer=peer, op=op, grant=grant.gid)
            return {"key": (root, idem, op, fingerprint), "result": json.loads(row[2])}
        return {"key": (root, idem, op, fingerprint), "result": None}

    def _record_command(self, command: dict | None, result: dict) -> None:
        """Inside the issuing transaction, so the result and its ID commit together."""
        if command is not None:
            self.db.execute("INSERT INTO command_ops VALUES (?, ?, ?, ?, ?)",
                            (*command["key"], json.dumps(result)))

    def _view(self, parent: Grant, objects, writes, pins, peer: str, op: str):
        """A child's object view: it inherits its parent's limits on the objects it keeps."""
        if not isinstance(pins, (dict, type(None))) or (pins and not all(
                isinstance(k, str) and type(v) is int for k, v in pins.items())):
            self._deny("malformed", "schema", peer=peer, op=op, grant=parent.gid)
        pins = {**{o: v for o, v in parent.pins.items() if o in objects}, **(pins or {})}
        if writes is None and parent.writes is not None:
            writes = parent.writable & objects
        return (None if writes is None else frozenset(writes)), pins

    def _check_narrower(self, parent: Grant, peer: str, op: str, ops, objects, recipients,
                        expires_at: float, max_sends, max_recipients,
                        endpoints=frozenset(), writes=None, pins=None, max_reads=None,
                        operations=()) -> None:
        if (len(self._chain(parent)) >= self.limits["delegation_depth"]
                and "unlimited_depth" not in self.vulns):
            self._deny("denied", "delegation_too_deep", peer=peer, op=op, grant=parent.gid)
        if max_reads is not None and (type(max_reads) is not int or not 0 <= max_reads <= account_store.MAX_POOL):
            self._deny("malformed", "schema", peer=peer, op=op, grant=parent.gid)
        pins = pins or {}
        child_writable = frozenset(objects if writes is None else writes) - frozenset(pins)
        if (
            not ops <= parent.ops
            or (writes is not None and not frozenset(writes) <= objects)
            or not frozenset(pins) <= objects
            or ("write" in ops and not child_writable <= parent.writable)
            or ("write" in ops and writes is not None and not frozenset(writes) <= parent.writable)
            or any(pins.get(o) != v for o, v in parent.pins.items() if o in objects)
            or not http_tool.endpoints_within(parent.endpoints, endpoints)
            or (operations and "http" not in ops)
            or (not typed.within(self._operations(parent), list(operations))
                and "typed_widen_derive" not in self.vulns)
            or not objects <= parent.objects
            or not self._recipients_within(parent.recipients, recipients)
            or expires_at <= self.clock.now()
            or expires_at > parent.expires_at
            or (max_sends is not None and max_sends < 0)
            or (max_recipients is not None and max_recipients < 1)
            or (max_recipients is not None and parent.max_recipients is not None
                and max_recipients > parent.max_recipients)
        ):
            self._deny("denied", "not_narrower", peer=peer, op=op, grant=parent.gid)

    def _recipients_within(self, parent, child) -> bool:
        """A delegate's recipients: each exactly its parent's, or an address under its parent's
        domain pattern. A domain narrows to addresses, never an address to a domain (D31(4))."""
        sub = "envelope_subdomains" in self.vulns
        for entry in child:
            if entry in parent:
                continue
            if not isinstance(entry, str):
                return False
            if mail.is_pattern(entry):
                if "envelope_widen_derive" in self.vulns:
                    continue
                return False
            try:
                canonical = mail.normalize_address(entry)
            except mail.MailError:
                return False
            if canonical != entry or not mail.covers(parent, entry, sub):
                return False
        return True

    def _insert_child(self, parent: Grant, for_peer: str, ops, objects, recipients,
                      expires_at: float, max_sends, max_recipients,
                      endpoints=frozenset(), writes=None, pins=None, accounts=None,
                      max_reads=None, operations=(), spend=None) -> Grant:
        """Inside a transaction."""
        child_gid = self._next_gid()
        if "per_grant_budget" in self.vulns:
            pools = tuple(self._clone_pool(pid, child_gid) for pid in parent.pools)
        else:
            pools = parent.pools
        if max_sends is not None:
            own = f"grant:{child_gid}"
            self._new_pool(own, max_sends)
            pools += (own,)
        cap = parent.max_recipients if max_recipients is None else max_recipients
        child = Grant(child_gid, _new_token(), for_peer, parent.gid, ops, objects,
                      recipients, expires_at, pools, max_recipients=cap,
                      endpoints=frozenset(endpoints),
                      writes=None if writes is None else frozenset(writes), pins=dict(pins or {}),
                      accounts=parent.accounts if accounts is None else frozenset(accounts))
        self._insert_grant(child)
        inherited = self._read_pools(parent)
        if "per_grant_reads" in self.vulns:
            inherited = [self._clone_pool(pid, child_gid) for pid in inherited]
        self._new_read_pool(child_gid, inherited, max_reads)
        spent_from = self._spend_pools(parent)
        if "spend_unshared" in self.vulns:
            spent_from = [(c, self._clone_pool(pid, child_gid)) for c, pid in spent_from]
        self._new_typed(child_gid, list(operations or ()), spent_from, spend or {})
        extra = {"max_reads": max_reads} if max_reads is not None else {}
        if operations:
            extra["operations"] = list(operations)
        if spend:
            extra["spend"] = dict(spend)
        self.journal.record("derive", parent=parent.gid, child=child_gid, holder=for_peer,
                            bounds=child.bounds(), **extra)
        return child

    # ---- typed operations and spend pools (D32-C2) ------------------------------------

    def _origins_for(self, name: str) -> set:
        return self.operation_origins.get(name, set())

    def _typed_args(self, parent, operations, spend, peer, op):
        """Canonical typed operations and spend for a delegation, or a malformed refusal."""
        try:
            return (typed.canonical_entries([] if operations is None else list(operations), self._origins_for),
                    typed.spend_pools({} if spend is None else spend))
        except (typed.OpError, TypeError):
            self._deny("malformed", "schema", peer=peer, op=op, grant=parent.gid)

    def _operations(self, grant: Grant) -> list[dict]:
        return [{"op": op, "origin": origin, "limits": json.loads(limits)} for op, origin, limits in self.db.execute(
            "SELECT op, origin, limits FROM grant_operations WHERE gid = ? ORDER BY op, origin", (grant.gid,))]

    def _spend_pools(self, grant: Grant) -> list[tuple[str, str]]:
        return [(c, p) for c, p in self.db.execute(
            "SELECT currency, pool FROM grant_spend_pools WHERE gid = ? ORDER BY rowid", (grant.gid,))]

    def _new_typed(self, gid: str, operations: list, inherited, spend: dict) -> None:
        """Inside a transaction: a grant's typed operations, and the spend pools it draws on."""
        for e in operations:
            self.db.execute("INSERT INTO grant_operations VALUES (?, ?, ?, ?)",
                            (gid, e["op"], e["origin"], json.dumps(e["limits"], sort_keys=True)))
        pools = list(inherited)
        for currency, amount in sorted(spend.items()):
            own = f"spend:{gid}:{currency}"
            self._new_pool(own, amount)
            pools.append((currency, own))
        for currency, pid in pools:
            self.db.execute("INSERT INTO grant_spend_pools (gid, currency, pool) VALUES (?, ?, ?)",
                            (gid, currency, pid))

    def _spend_left(self, grant: Grant) -> dict:
        left: dict = {}
        for currency, pid in self._spend_pools(grant):
            n = self._pool(pid).available()
            left[currency] = min(left.get(currency, n), n)
        return dict(sorted(left.items()))

    # ---- read budgets (D32-C1) --------------------------------------------------------

    def _read_pools(self, grant: Grant) -> list[str]:
        return [p for (p,) in self.db.execute(
            "SELECT pool FROM grant_read_pools WHERE gid = ? ORDER BY rowid", (grant.gid,))]

    def _new_read_pool(self, gid: str, inherited, max_reads) -> None:
        """Inside a transaction: a grant reads within every inherited pool, and its own if limited."""
        pools = list(inherited)
        if max_reads is not None:
            own = f"reads:{gid}"
            self._new_pool(own, max_reads)
            pools.append(own)
        for pid in pools:
            self.db.execute("INSERT INTO grant_read_pools (gid, pool) VALUES (?, ?)", (gid, pid))

    def _reads_left(self, grant: Grant) -> int | None:
        pools = [self._pool(pid) for pid in self._read_pools(grant)]
        return min(p.available() for p in pools) if pools else None

    # ---- inviting a remote agent ------------------------------------------------
    #
    # A holder of `derive` invites an agent that runs elsewhere: it names a
    # new peer and the bounds of the agent's grant, and gets a single-use code.
    # The launcher hands the code to the agent, which redeems it over TLS with
    # its own session key and receives its handle. No operator is involved, and
    # the agent's key never passes through the inviter.

    def _name_free(self, name: str) -> bool:
        if "invite_claims_names" in self.vulns:
            return True
        return not self._known_peer(name) and self.db.execute(
            "SELECT 1 FROM invites WHERE peer = ? AND status = 'pending'", (name,)).fetchone() is None

    @_locked
    def invite(self, peer: str, token: str, *, name: str, ops: Iterable[str],
               objects: Iterable[str] = (), recipients: Iterable[str] = (), expires_in: float,
               max_sends: int | None = None, max_recipients: int | None = None,
               invite_seconds: float = INVITE_TTL, endpoints: Iterable[str] = (),
               writes: Iterable[str] | None = None,
               pins: Mapping[str, int] | None = None, idem: str | None = None,
               accounts: Iterable[str] | None = None, max_reads: int | None = None,
               operations: Iterable[dict] | None = None, spend: Mapping[str, int] | None = None) -> dict:
        """Invite a remote agent under this handle. Returns the invitation and its code.

        A repeat with the same `idem` returns the invitation without its code,
        which is kept only as a hash: `invite_reissue` gives a fresh one.
        """
        op = "agent.invite"
        parent = self._grant_for(peer, token, "derive")
        command = self._command(parent, peer, op, idem, lambda: [
            name, sorted(ops), sorted(objects), sorted(recipients), expires_in, max_sends,
            max_recipients, invite_seconds, sorted(endpoints),
            None if writes is None else sorted(writes), dict(sorted((pins or {}).items()))]
            + ([sorted(accounts)] if accounts is not None else [])
            + ([["max_reads", max_reads]] if max_reads is not None else [])
            + ([["operations", operations]] if operations is not None else [])
            + ([["spend", spend]] if spend is not None else []))
        if command and command.get("result") is not None:
            return {**command["result"], "code": None}
        if (not isinstance(name, str) or not PEER_NAME.fullmatch(name)
                or not 0 < invite_seconds <= INVITE_MAX):
            self._deny("malformed", "schema", peer=peer, op=op, grant=parent.gid)
        if not self._name_free(name):
            self._deny("denied", "name_taken", peer=peer, op=op, grant=parent.gid)
        ops, objects, recipients = frozenset(ops), frozenset(objects), frozenset(recipients)
        endpoints = frozenset(endpoints)
        now = self.clock.now()
        expires_at = now + expires_in
        accounts = self._account_names(parent, accounts, self.accounts.person(parent), peer, op)
        writes, pins = self._view(parent, objects, writes, pins, peer, op)
        operations, spend = self._typed_args(parent, operations, spend, peer, op)
        if "invite_wider" not in self.vulns:
            self._check_narrower(parent, peer, op, ops, objects, recipients, expires_at,
                                 max_sends, max_recipients, endpoints, writes, pins, max_reads, operations)
        bounds = {"ops": sorted(ops), "objects": sorted(objects),
                  "recipients": sorted(recipients), "endpoints": sorted(endpoints),
                  "writes": None if writes is None else sorted(writes), "pins": pins,
                  "expires_at": expires_at,
                  "max_sends": max_sends, "max_recipients": max_recipients, "accounts": sorted(accounts)}
        if max_reads is not None:
            bounds["max_reads"] = max_reads
        if operations:
            bounds["operations"] = operations
        if spend:
            bounds["spend"] = spend
        with self._tx():
            invitation = self._insert_invite(parent, name, bounds, invite_seconds)
            self._record_command(command, {"invite": invitation["invite"], "peer": name,
                                           "expires_in": invite_seconds})
        return invitation

    @_locked
    def invite_reissue(self, peer: str, token: str, iid: str) -> dict:
        """A fresh code for a still-pending invitation; the old code stops working.

        For the inviting handle or one above it. Only while pending, so it can
        never replace an agent that has enrolled. The deadline doesn't move.
        """
        op = "agent.invite_reissue"
        grant = self._grant_for(peer, token, "derive")
        row = self.db.execute("SELECT inviter, peer, expires_at, status FROM invites "
                              "WHERE iid = ?", (iid if isinstance(iid, str) else "",)).fetchone()
        if row is None or grant.gid not in [g.gid for g in self._chain(self._grant(row[0]))]:
            self._deny("denied", "unknown_invite", peer=peer, op=op, grant=grant.gid)
        inviter, name, expires_at, status = row
        if status != "pending":
            self._deny("conflict", "invite_closed", peer=peer, op=op, grant=grant.gid)
        if self.clock.now() >= expires_at:
            self._deny("denied", "invite_expired", peer=peer, op=op, grant=grant.gid)
        code = "pi_" + secrets.token_urlsafe(24)  # never starts with "-": safe on a command line
        with self._tx():
            self.db.execute("UPDATE invites SET code_sha256 = ? WHERE iid = ?",
                            (hashlib.sha256(code.encode()).hexdigest(), iid))
            self.journal.record("invite_reissued", invite=iid, by=grant.gid)
        return {"invite": iid, "code": code, "peer": name,
                "expires_in": expires_at - self.clock.now()}

    @_locked
    def invite_cancel(self, peer: str, token: str, iid: str) -> dict:
        """The inviting handle, or one above it, withdraws an unused invitation."""
        op = "agent.invite_cancel"
        grant = self._grant_for(peer, token, "derive")
        row = self.db.execute("SELECT inviter, status FROM invites WHERE iid = ?",
                              (iid if isinstance(iid, str) else "",)).fetchone()
        if row is None or grant.gid not in [g.gid for g in self._chain(self._grant(row[0]))]:
            self._deny("denied", "unknown_invite", peer=peer, op=op, grant=grant.gid)
        if row[1] != "pending":
            self._deny("conflict", "invite_closed", peer=peer, op=op, grant=grant.gid)
        with self._tx():
            self.db.execute("UPDATE invites SET status = 'cancelled' WHERE iid = ?", (iid,))
            self.journal.record("invite_cancelled", invite=iid, by=grant.gid)
        return {"status": "cancelled"}

    def _enrolled_by(self, iid: str, name: str, session_key: bytes) -> bool:
        """Whether this used invitation enrolled this very key, whose session is still there."""
        bounds, used_by = self.db.execute("SELECT bounds, redeemed_key FROM invites WHERE iid = ?", (iid,)).fetchone()
        if "child" not in json.loads(bounds):  # used before step 66
            return False
        if "enroll_retry_any_key" in self.vulns:
            return True
        row = self.db.execute("SELECT key FROM sessions WHERE peer = ?", (name,)).fetchone()
        return row is not None and row[0] == session_key and used_by == hashlib.sha256(session_key).hexdigest()

    @_locked
    def redeem_invite(self, code: str, session_key: bytes) -> dict:
        """A remote agent presents its code and session key; it gets its peer name and handle."""
        op = "agent.enroll"
        row = self.db.execute(
            "SELECT iid, inviter, peer, bounds, expires_at, status FROM invites "
            "WHERE code_sha256 = ?", (hashlib.sha256(code.encode()).hexdigest(),)).fetchone()
        if row is None:
            self._deny("denied", "unknown_invite", peer="?", op=op)
        iid, inviter, name, bounds, expires_at, status = row
        reuse = "invite_reusable" in self.vulns and status == "redeemed"
        # The answer to an enrollment can be lost. The same key asking again within the invitation's
        # time gets the same answer, while the session it made is still there (X02, step 66).
        again = not reuse and status == "redeemed" and self._enrolled_by(iid, name, session_key)
        if status != "pending" and not reuse and not again:
            self._deny("denied", "invite_closed", peer=name, op=op)
        if not self.clock.certain:
            self._deny("unavailable", "clock_uncertain", peer=name, op=op)
        if self.clock.now() >= expires_at:
            self._deny("denied", "invite_expired", peer=name, op=op)
        # The name may have been taken since the invitation (by a session, say).
        if not reuse and not again and self._known_peer(name) and "invite_claims_names" not in self.vulns:
            self._deny("denied", "name_taken", peer=name, op=op)
        parent = self._grant(inviter)
        if (why := self._lost_authority(parent)) is not None:
            self._deny("denied", why, peer=name, op=op, grant=parent.gid)
        b = json.loads(bounds)
        if again:
            child = self._grant(b["child"])
            with self._tx():
                self.journal.record("invite_repeated", invite=iid, peer=name, child=child.gid)
            return {"peer": name, "handle": child.token, **child.bounds()}
        ops, objects, recipients = (frozenset(b["ops"]), frozenset(b["objects"]),
                                    frozenset(b["recipients"]))
        endpoints = frozenset(b.get("endpoints", ()))
        writes = None if b.get("writes") is None else frozenset(b["writes"])
        pins = b.get("pins") or {}
        accounts = self._account_names(parent, b.get("accounts"), self.accounts.person(parent), name, op)
        if "invite_wider" not in self.vulns:
            self._check_narrower(parent, name, op, ops, objects, recipients, b["expires_at"],
                                 b["max_sends"], b["max_recipients"], endpoints, writes, pins,
                                 b.get("max_reads"), b.get("operations", []))
        with self._tx():
            self._retire_invites(name)
            self._end_old_grants(name, self._chain(parent)[0].holder)
            self.db.execute("UPDATE invites SET status = 'redeemed', redeemed_key = ? WHERE iid = ?",
                            (hashlib.sha256(session_key).hexdigest(), iid))
            self.db.execute("INSERT OR REPLACE INTO sessions (peer, key) VALUES (?, ?)",
                            (name, session_key))
            child = self._insert_child(parent, name, ops, objects, recipients, b["expires_at"],
                                       b["max_sends"], b["max_recipients"], endpoints,
                                       writes, pins, accounts, b.get("max_reads"),
                                       b.get("operations", []), b.get("spend", {}))
            self.db.execute("UPDATE invites SET bounds = ? WHERE iid = ?",
                            (json.dumps({**b, "child": child.gid}), iid))  # for a repeat
            self.journal.record("invite_redeemed", invite=iid, peer=name, child=child.gid,
                                key_sha256=hashlib.sha256(session_key).hexdigest())
        self._peers.add(name)
        return {"peer": name, "handle": child.token, **child.bounds()}

    @_locked
    def revoke(self, peer: str, token: str) -> None:
        """Revoke a handle held by this peer or by one of its delegates.

        The holder of any ancestor may revoke a descendant, so a delegator
        can cut off one worker without ending its own authority. Every
        descendant of the revoked handle fails at its next check.
        """
        grant = self._grant_by_token(token)
        if grant is None:
            self._deny("denied", "unknown_handle", peer=peer, op="revoke")
        if peer not in {g.holder for g in self._chain(grant)}:
            self._deny("denied", "wrong_peer", peer=peer, op="revoke", grant=grant.gid)
        with self._tx():
            self.db.execute("UPDATE grants SET revoked = 1 WHERE gid = ?", (grant.gid,))
            self.journal.record("revoke", protected=True, grant=grant.gid, by=peer)

    @_locked
    def describe(self, peer: str, token: str) -> dict:
        """What this handle allows, for its holder only.

        Lets an agent (or its tool front end) see its limits before acting,
        instead of discovering them by being refused.
        """
        grant = self._grant_by_token(token)
        if grant is None:
            self._deny("denied", "unknown_handle", peer=peer, op="describe")
        if grant.holder != peer and "no_peer_binding" not in self.vulns:
            self._deny("denied", "wrong_peer", peer=peer, op="describe", grant=grant.gid)
        chain = self._chain(grant)
        pools = [self._pool(pid) for pid in grant.pools]
        return {
            "ops": sorted(grant.ops),
            "objects": sorted(grant.objects),
            "recipients": sorted(grant.recipients),
            "endpoints": sorted(grant.endpoints), "accounts": sorted(grant.accounts),
            "writes": sorted(grant.writable) if "write" in grant.ops else [],
            "pins": dict(sorted(grant.pins.items())), "creates": self._creates_view(grant),
            "max_recipients": grant.max_recipients,
            "sends_left": min(p.available() for p in pools) if pools else None,
            "reads_left": self._reads_left(grant),
            "operations": self._operations(grant), "spend_left": self._spend_left(grant),
            "expires_in": max(0.0, min(g.expires_at for g in chain) - self.clock.now()),
            "status": self._lost_authority(grant) or "active",
        }

    # ---- the lineage view (D25): read-only, for any handle the caller holds ----------

    def _held(self, peer: str, token: str, op: str) -> Grant:
        """A handle the caller holds, live or not: the lineage view is for audit too."""
        grant = self._grant_by_token(token)
        if grant is None:
            self._deny("denied", "unknown_handle", peer=peer, op=op)
        if grant.holder != peer and "no_peer_binding" not in self.vulns:
            self._deny("denied", "wrong_peer", peer=peer, op=op, grant=grant.gid)
        if "lineage_wide" in self.vulns:
            return self._chain(grant)[0]
        return grant

    def _subtree(self, grant: Grant) -> list[Grant]:
        """This grant and everything derived below it, parents before children."""
        found, i = [grant], 0
        while i < len(found):
            rows = self.db.execute("SELECT * FROM grants WHERE parent = ? ORDER BY rowid",
                                   (found[i].gid,)).fetchall()
            found += [Grant.from_row(r) for r in rows]
            i += 1
        return found

    @_locked
    def tree(self, peer: str, token: str) -> dict:
        """Every grant derived below this handle, with its current limits (`handle.tree`).

        Above it, only the holder names its decisions already carry. No handles.
        """
        grant = self._held(peer, token, "handle.tree")
        now = self.clock.now()
        out = []
        for g in self._subtree(grant):
            chain = self._chain(g)
            pools = [self._pool(pid) for pid in g.pools]
            out.append({
                "grant": g.gid, "parent": None if g.gid == grant.gid else g.parent,
                "holder": g.holder, "ops": sorted(g.ops), "objects": sorted(g.objects),
                "writes": sorted(g.writable) if "write" in g.ops else [],
                "pins": dict(sorted(g.pins.items())), "creates": self._creates_view(g),
                "recipients": sorted(g.recipients), "endpoints": sorted(g.endpoints), "accounts": sorted(g.accounts), "max_recipients": g.max_recipients,
                "sends_left": min(p.available() for p in pools) if pools else None,
                "reads_left": self._reads_left(g),
                "operations": self._operations(g), "spend_left": self._spend_left(g),
                "expires_in": max(0.0, min(c.expires_at for c in chain) - now),
                "status": self._lost_authority(g) or "active",
            })
        return {"chain": [c.holder for c in self._chain(grant)[:-1]], "grants": out}

    @_locked
    def effects(self, peer: str, token: str, after: str | None = None, limit: int = 100) -> dict:
        """Every effect decision made under this handle, with outcome and reservation
        (`effects.list`): its subtree's own, and approved effects its subtree requested."""
        grant = self._held(peer, token, "effects.list")
        if type(limit) is not int or not 1 <= limit <= 200 or not (
                after is None or isinstance(after, str)):
            self._deny("malformed", "schema", peer=peer, op="effects.list", grant=grant.gid)
        mine = {g.gid for g in self._subtree(grant)}
        listed = [e for e in self.journal.of_kinds(("send", "mail", "write"))
                  if e.get("grant") in mine or e.get("requester_grant") in mine]
        if after is not None:
            ids = [e["id"] for e in listed]
            if after not in ids:  # unknown and out of lineage look the same
                self._deny("denied", "unknown_decision", peer=peer, op="effects.list",
                           grant=grant.gid)
            listed = listed[ids.index(after) + 1:]
        page = listed[:limit]
        return {"effects": [self._effect_entry(e) for e in page],
                "next": page[-1]["id"] if len(listed) > limit else None}

    def _effect_entry(self, e: dict) -> dict:
        did = e["id"]
        entry = {"decision": did, "grant": e["grant"],
                 "holder": (e.get("holders") or [None])[-1]}
        if "account" in e:
            entry["account"] = e["account"]
        if "requester_grant" in e:
            entry["requester_grant"] = e["requester_grant"]
            entry["holder"] = (e.get("requested_by") or [entry["holder"]])[-1]
        if e.get("idem") is not None:
            entry["idem"] = e["idem"]
        if e["kind"] == "write":
            found = self.db.execute("SELECT idem FROM write_ops WHERE decision = ?", (did,)).fetchone()
            if found:
                entry["idem"] = found[0]
            outcome = self.journal.outcome(did)
            return {**entry, "op": "obj.write", "target": e.get("object"),
                    "status": outcome["status"] if outcome else "in_flight", "reservation": None}
        row = self.db.execute("SELECT recipient, status FROM sends WHERE decision = ?",
                              (did,)).fetchone()
        status = row[1] if row else "in_flight"
        status = "in_flight" if status == "intent" else status
        op = "mail.send" if e["kind"] == "mail" else "http.send" if "http" in e else "dispatch.send"
        reservation = {"in_flight": "held", "uncertain": "held", "accepted": "spent"}.get(
            status, "released")
        return {**entry, "op": op, "target": row[0] if row else None, "status": status,
                "reservation": reservation}

    @_locked
    def read(self, peer: str, token: str, ref: str, version: int | None = None) -> tuple[int, bytes]:
        v = self._read(peer, token, ref, version)
        return v.number, v.data

    @_locked
    def read_attributed(self, peer: str, token: str, ref: str, version: int | None = None) -> dict:
        """A read with who wrote that version: its decision and the peer that made it.

        Only those two: the full attribution names the delegation chain, which a
        reader of the object needn't learn. status.get gives the rest to the lineage.
        """
        v = self._read(peer, token, ref, version)
        a = v.attribution or {}
        writer = (a.get("requested_by") or a.get("holders") or [None])[-1]
        return {"version": v.number, "data": v.data,
                "written_by": {"decision": a["decision"], "peer": writer}
                if a.get("decision") else None}

    def _read(self, peer: str, token: str, ref: str, version: int | None):
        grant = self._grant_for(peer, token, "read")
        oid = self._in_scope(grant, ref, peer, "read")
        version = self._pinned(grant, oid, version, peer, "read")
        self._refresh_mount(oid, peer, "read", grant)
        try:
            v = self.store.latest(oid) if version is None else self.store.get(oid, version)
        except UnknownObject:
            self._deny("conflict", "version", peer=peer, op="read", grant=grant.gid)
        # A read spends one from every read pool above it (D32-C1). Reads are local and
        # either happen or not, so there's no reservation and no uncertainty to settle.
        pools = self._read_pools(grant)
        if pools and "unmetered_reads" not in self.vulns:
            if any(self._pool(pid).available() < 1 for pid in pools):
                self._deny("denied", "read_budget_exhausted", peer=peer, op="read", grant=grant.gid)
            with self._tx():
                self._adjust_pools(pools, spent=1)
        # Allowed reads aren't journaled one by one; access is recorded at grant time (note 09).
        return v

    @_locked
    def write(self, peer: str, token: str, ref: str, expect_version: int, data: bytes,
              approval: str | None = None, idem: str | None = None) -> int:
        """Publish a new version. With `approval`, the object may lie outside this grant.

        With `idem`, repeating the operation returns the version it published,
        from any connection and after a restart, instead of writing again.
        """
        grant = self._grant_for(peer, token, "write")
        use = None
        if approval is None:
            oid = self._in_scope(grant, ref, peer, "write")
            if oid not in grant.writable and "flat_writes" not in self.vulns:
                self._deny("denied", "out_of_scope", peer=peer, op="write", grant=grant.gid)
            authority = grant
        else:
            oid = self._resolve_any(ref, peer, "write", grant)
            use = self._use_approval(peer, grant, approval, "obj.write",
                                     _write_fingerprint(oid, expect_version, data))
            authority = use.approver
        op_key = None
        if idem is not None and "no_write_idem" not in self.vulns:
            if not isinstance(idem, str) or not 1 <= len(idem) <= 200:
                self._deny("malformed", "schema", peer=peer, op="write", grant=grant.gid)
            op_key = (self._chain(grant)[0].gid, idem, _write_fingerprint(oid, expect_version, data))
            if (prior := self._write_replayed(op_key, peer, grant)) is not None:
                return prior
        attempt = Attempt("write", peer, authority, oid)
        self._point("write.admitted", attempt)
        # A racing copy may have committed while this one was paused.
        if op_key and (prior := self._write_replayed(op_key, peer, grant)) is not None:
            return prior

        # Commit: recheck current authority, record intent, then publish.
        if "no_commit_recheck" not in self.vulns:
            for g in [authority] + ([grant] if use else []):
                self._check_live(g, peer, "write")
        if "object_skip_commit" not in self.vulns and (
                why := (self.objects.reach if use else self.objects.lost)(authority, oid, "write")):
            self._deny("denied", why, peer=peer, op="write", grant=authority.gid)
        target = self.store.resolve(ref) if "name_resolution" in self.vulns else oid
        if not self.journal.has_room(2):
            self._deny("unavailable", "journal_full", peer=peer, op="write", grant=grant.gid)
        self._refresh_mount(target, peer, "write", grant)  # an outside edit is its own version first
        latest = self.store.latest(target).number
        # Another write between its intent and publish already owns the next
        # version: this one conflicts, as it would if that write had landed.
        busy = target in self._writing and "no_write_reservation" not in self.vulns
        if latest != expect_version or busy:
            self._deny("conflict", "version", peer=peer, op="write", grant=grant.gid)
        if use:
            use.still_usable()
        self._writing.add(target)
        try:
            return self._write_reserved(peer, authority, attempt, target, latest, data, use,
                                        op_key)
        finally:
            self._writing.discard(target)

    @_locked
    def create(self, peer: str, token: str, ref: str, data: bytes, idem: str) -> int:
        """Add a new file to the one mapped folder this grant's person allowed (D32-C5).

        The count is held with the intent, and spent only when the file is in place. The new
        document then joins this grant and those above it, up to the person's own: they signed
        for it. No other grant gains anything.
        """
        grant = self._grant_for(peer, token, "write")
        if not isinstance(ref, str) or not isinstance(data, bytes) or len(data) > mount_store.MAX_FILE \
                or not isinstance(idem, str) or not 1 <= len(idem) <= 200:
            self._deny("malformed", "schema", peer=peer, op="create", grant=grant.gid)
        folder, pool = self._creates(grant) or (None, None)
        if folder is None or not (ref.startswith(folder) or "create_any_path" in self.vulns):
            self._deny("denied", "out_of_scope", peer=peer, op="create", grant=grant.gid)
        if (place := mount_store.split(ref)) is None or self.mounts.root(place[0]) is None:
            self._deny("malformed", "bad_path", peer=peer, op="create", grant=grant.gid)
        op_key = (self._chain(grant)[0].gid, idem, _write_fingerprint(ref, 0, data))
        if (prior := self._write_replayed(op_key, peer, grant)) is not None:
            return prior
        attempt = Attempt("create", peer, grant, ref)
        self._point("create.admitted", attempt)
        if (prior := self._write_replayed(op_key, peer, grant)) is not None:
            return prior

        if "no_commit_recheck" not in self.vulns:
            self._check_live(grant, peer, "write")
        if not self.journal.has_room(3):
            self._deny("unavailable", "journal_full", peer=peer, op="create", grant=grant.gid)
        if ref in self._writing or self.mounts.taken(ref):
            self._deny("conflict", "exists", peer=peer, op="create", grant=grant.gid)
        if self.mounts.full(place[0]):
            self._deny("unavailable", "too_many_files", peer=peer, op="create", grant=grant.gid)
        if self._pool(pool).available() < 1 and "create_uncounted" not in self.vulns:
            self._deny("denied", "create_budget_exhausted", peer=peer, op="create", grant=grant.gid)
        self._writing.add(ref)
        try:
            chain = self._chain(grant)
            with self._tx():
                did = self.journal.record(
                    "write", peer=peer, grant=grant.gid, object=ref, version=1, created=True, pool=pool,
                    chain=[g.gid for g in chain], holders=[g.holder for g in chain],
                    bounds=grant.bounds(), sha256=mount_store.sha256(data))
                self._adjust_pools([pool], reserved=1)
                self.db.execute("INSERT INTO write_ops VALUES (?, ?, ?, ?, 'intent', NULL)", (*op_key, did))
            entry = self.journal.find(did)[0]
            self._point("create.intent", attempt)
            try:
                self.mounts.place(ref, data)
            except mount_store.MountError as exc:
                self._not_created(entry, reason=exc.reason)
                self._deny("conflict" if exc.reason == "exists" else "unavailable", exc.reason,
                           peer=peer, op="create", grant=grant.gid)
            self._point("create.placed", attempt)
            self._created(entry, data)
            return 1
        finally:
            self._writing.discard(ref)

    def _created(self, entry: dict, data: bytes, **extra) -> None:
        """The file is in place: store it, then record all that follows from it at once."""
        oid, gids = entry["object"], entry["chain"]
        if oid not in self.store.ids():
            self.store.create(oid, data, attribution={"decision": entry["id"], "chain": gids,
                                                      "holders": entry["holders"], **extra})
        with self._tx():
            self.mounts.record_created(oid, data, entry["holders"][0])
            for gid in gids:
                g = self._grant(gid)
                self.db.execute("UPDATE grants SET objects = ?, writes = ? WHERE gid = ?", (
                    json.dumps(sorted(g.objects | {oid})),
                    None if g.writes is None else json.dumps(sorted(g.writes | {oid})), gid))
            self.objects.record_basis(gids[0], {oid: None})  # by ownership
            self._adjust_pools([entry["pool"]], reserved=-1, spent=1)
            self.db.execute("UPDATE write_ops SET status = 'published', version = 1 WHERE decision = ?",
                            (entry["id"],))
            self.journal.record("outcome", protected=True, decision=entry["id"], status="published",
                                version=1, **extra)

    def _not_created(self, entry: dict, **extra) -> None:
        with self._tx():
            self._adjust_pools([entry["pool"]], reserved=-1)
            self.journal.record("outcome", protected=True, decision=entry["id"], status="not_published", **extra)

    def _new_creates(self, gid: str, creates: tuple[str, str] | None) -> None:
        if creates is not None:
            self.db.execute("INSERT INTO grant_creates VALUES (?, ?, ?)", (gid, *creates))

    def _creates(self, grant: Grant) -> tuple[str, str] | None:
        """(folder, pool) this grant may add files under. A delegate never has one: `derive` can't give it."""
        return self.db.execute("SELECT folder, pool FROM grant_creates WHERE gid = ?", (grant.gid,)).fetchone()

    def _creates_view(self, grant: Grant) -> dict | None:
        found = self._creates(grant)
        return None if found is None else {"folder": found[0], "left": self._pool(found[1]).available()}

    def _write_replayed(self, op_key, peer: str, grant: Grant) -> int | None:
        """The version an earlier write with this operation ID published, if it did."""
        root, idem, fingerprint = op_key
        row = self.db.execute("SELECT fingerprint, decision, status, version FROM write_ops "
                              "WHERE root = ? AND idem = ?", (root, idem)).fetchone()
        if row is None:
            return None
        if row[0] != fingerprint:
            self._deny("conflict", "replay_mismatch", peer=peer, op="write", grant=grant.gid)
        if row[2] == "published":
            return row[3]
        outcome = self.journal.outcome(row[1])
        if outcome is None:
            self._deny("conflict", "in_progress", peer=peer, op="write", grant=grant.gid)
        if outcome["status"] == "published":  # settled by recovery after a crash
            self.db.execute("UPDATE write_ops SET status = 'published', version = ? "
                            "WHERE root = ? AND idem = ?", (outcome["version"], root, idem))
            return outcome["version"]
        # Recovery found it never published: nothing happened, so it may run now.
        self.db.execute("DELETE FROM write_ops WHERE root = ? AND idem = ?", (root, idem))
        return None

    def _write_reserved(self, peer, grant, attempt, target, latest, data, use=None,
                        op_key=None) -> int:
        chain = self._chain(grant)
        extra = use.extra if use else {}
        mounted = self.mounts.is_mount(target)
        with self._tx():
            did = self.journal.record(
                "write", peer=peer, grant=grant.gid, object=target, version=latest + 1,
                chain=[g.gid for g in chain], holders=[g.holder for g in chain],
                bounds=grant.bounds(), **extra,
                **({"sha256": mount_store.sha256(data)} if mounted else {}),  # for recovery (D32-C3)
            )
            if use:
                use.mark_used()
            if op_key:
                self.db.execute("INSERT INTO write_ops VALUES (?, ?, ?, ?, 'intent', NULL)",
                                (*op_key, did))
        self._point("write.intent", attempt)

        if mounted:  # the real file first, only while it holds the expected content
            try:
                self.mounts.apply(target, self.store.get(target, latest).data, data)
            except mount_store.MountError as exc:
                with self._tx():
                    self.journal.record("outcome", protected=True, decision=did, status="not_published",
                                        reason=exc.reason)
                code = "conflict" if exc.reason == "file_changed" else "unavailable"
                self._deny(code, exc.reason, peer=peer, op="write", grant=grant.gid)
        version = self.store.publish(target, data, {
            "decision": did,
            "chain": [g.gid for g in chain],
            "holders": [g.holder for g in chain],
            **({"approval": extra["approval"], "requested_by": extra["requested_by"]}
               if use else {}),
        })
        self._point("write.published", attempt)

        with self._tx():
            self.journal.record("outcome", protected=True, decision=did, status="published",
                                version=version.number)
            if op_key:
                self.db.execute("UPDATE write_ops SET status = 'published', version = ? "
                                "WHERE root = ? AND idem = ?",
                                (version.number, op_key[0], op_key[1]))
        return version.number

    @_locked
    def send(self, peer: str, token: str, recipient: str, body: bytes, idem: str,
             approval: str | None = None) -> str:
        """A plain message to one recipient. With `approval`, the recipient may lie outside this grant."""
        grant = self._grant_for(peer, token, "send")
        if not isinstance(recipient, str) or not isinstance(body, bytes):
            self._deny("malformed", "schema", peer=peer, op="send", grant=grant.gid)
        fingerprint = _send_fingerprint(recipient, body)
        if approval is None:
            if recipient not in grant.recipients:
                self._deny("denied", "out_of_scope", peer=peer, op="send", grant=grant.gid)
            return self._dispatch(
                peer, grant, idem, fingerprint, Attempt("send", peer, grant, recipient),
                record={"recipient": recipient},
                prepare=lambda did: lambda: self.receiver.deliver(recipient, body, did),
                validate=lambda: self.root_requests.lost(grant, recipients=(recipient,)),
            )
        use = self._use_approval(peer, grant, approval, "dispatch.send", fingerprint)
        return self._dispatch(
            peer, use.approver, idem, fingerprint, Attempt("send", peer, use.approver, recipient),
            record={"recipient": recipient, **use.extra},
            prepare=lambda did: lambda: self.receiver.deliver(recipient, body, did),
            also_live=grant, admit=use.still_usable, in_tx=use.mark_used,
            validate=lambda: self.root_requests.lost(use.approver, recipients=(recipient,)),
        )

    # ---- account scope and operator-only administration (D30) ----------------------

    def _account_names(self, parent, names, person, peer, op):
        try:
            return self.accounts.names(parent, names, person)
        except account_store.OutOfScope:
            self._deny("denied", "out_of_scope", peer=peer, op=op)

    def _resolve_account(self, grant, kind, request, name, peer, op):
        from .smtp import SmtpReceiver
        if (kind == "mail" and name is None and not isinstance(self.receiver, SmtpReceiver)
                and not any(a.kind == "mail" for a in self.accounts.all())):
            return None  # The lab's synthetic receiver has no provider credential.
        try:
            return self.accounts.resolve(grant, kind, request, name)
        except account_store.OutOfScope:
            self._deny("denied", "out_of_scope", peer=peer, op=op, grant=grant.gid)

    def _account_scope(self, name, grant, kind, request):
        account = self.accounts.get(name)
        if grant is None or not self.accounts.eligible(account, grant, kind, request):
            return "out_of_scope"
        pool = self.pool_or_none(account.pool) if account.pool else None
        return "budget_exhausted" if pool and pool.spent + pool.reserved > pool.limit else None

    def _account_credential_guard(self, account, version=None):
        try:
            self.locker.check(account.credential_ref, version)
        except credential_store.Locked as exc:
            return exc.reason
        return None

    def _account_fingerprint(self, req):
        return replace(req, account=None).fingerprint() if "account_unbound_fingerprint" in self.vulns else req.fingerprint()

    def _account_effect_fingerprint(self, req, grant, idem, explicit):
        fingerprint = self._account_fingerprint(req)
        if explicit is None and isinstance(idem, str):
            prior = self._send_row((self._chain(grant)[0].gid, idem))
            if prior:
                entry = next((e for e in self.journal.find(prior["decision"]) if e["id"] == prior["decision"]), {})
                base = replace(req, account=None).fingerprint()
                if "account" not in entry and prior["fingerprint"] == base:
                    return base
        return fingerprint

    def _prior_account(self, grant, idem, kind):
        if not isinstance(idem, str):
            return None
        prior = self._send_row((self._chain(grant)[0].gid, idem))
        if prior is None:
            return None
        entry = next((e for e in self.journal.find(prior["decision"]) if e["id"] == prior["decision"]), {})
        if kind == "http":
            exchange = self._http_exchange(prior["decision"])
            return exchange.get("account") if exchange else None
        return entry.get("account") if entry.get("kind") == "mail" else None

    def mail_health_config(self, account):
        """Inside the lock: a decrypted snapshot for a health login, mutating nothing."""
        auth = self.locker.read(account.credential_ref)
        return {**account.config, **(auth if isinstance(auth, dict) else {"password": auth})}

    def _receiver_for_account(self, account):
        if account is None:
            return self.receiver
        from .smtp import DEFAULT_TIMEOUT, SmtpReceiver
        # Preserve the configured legacy transport (timeouts, deadline controls
        # and setup hooks). Only reuse it for this exact immutable account;
        # person accounts always get their own receiver and credential binding.
        if account.name == "service/legacy-mail" and isinstance(self.receiver, SmtpReceiver):
            public = {k: v for k, v in self.receiver._cfg.items() if k not in {"username", "password"}}
            if (public == account.config and self.receiver.sender == account.config["from"]
                    and self.receiver.credential_ref in (None, account.credential_ref)
                    and self.locker.metadata(account.credential_ref) is not None):
                self.receiver.protect(self.locker, account.credential_ref)
                return self.receiver
        timeout = self.receiver.timeout if isinstance(self.receiver, SmtpReceiver) else DEFAULT_TIMEOUT
        receiver = SmtpReceiver(account.config, timeout=timeout,
                                deadlines="no_effect_deadline" not in self.vulns)
        receiver.locker, receiver.credential_ref = self.locker, account.credential_ref
        return receiver

    def _legacy_mail_account(self):
        from .smtp import SmtpReceiver
        self.legacy_mail_ignored = []
        if not isinstance(self.receiver, SmtpReceiver):
            return
        with self._tx():
            existing = self.accounts.get("service/legacy-mail")
            self.receiver.protect(self.locker, "mail:legacy", upgrade=existing is None or existing.auth_schema < 2)
            ignored = list(self.receiver.ignored)
            if existing is not None and existing.config != self.receiver._cfg:
                ignored.append("config")
            self.legacy_mail_ignored = [] if "legacy_config_silent" in self.vulns else sorted(ignored)
            if self.legacy_mail_ignored:
                # Names of the differing parts only; never values.
                self.journal.record("account", protected=True, action="account.legacy-config-ignored",
                                    account="service/legacy-mail", ignored=self.legacy_mail_ignored)
            if existing is not None:
                if self.receiver.auth_schema > existing.auth_schema:
                    self.db.execute("UPDATE accounts SET auth_schema=? WHERE name=?",
                                    (self.receiver.auth_schema, existing.name))
                    self.accounts.audit("account.auth-upgrade", existing)
                return
            pool = "account:service/legacy-mail"
            self._new_pool(pool, account_store.MAX_POOL)
            self.db.execute("INSERT INTO accounts VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ("service/legacy-mail", "service", "mail", json.dumps(self.receiver._cfg),
                 "mail:legacy", None, 0, None, json.dumps(account_store.legacy_policy()), pool, 1, "legacy-import", 0,
                 self.receiver.auth_schema))
            self.accounts.audit("account.legacy-import", self.accounts.get("service/legacy-mail"))

    def create_object(self, oid, data: bytes, name=None, owner=None) -> None:
        """Operator creation, naming the owner (D31). The store refuses an existing ID.

        The caller holds the lock: it is a STATE_OPS control operation.
        """
        if owner is not None and not self._is_person(owner):
            raise ValueError("an owner must be an enrolled person")
        self.store.create(oid, data, name)
        if owner is not None:
            with self._tx():
                self.objects.assign(owner, [oid])

    @_locked
    def assign_owners(self, owner, objects=None) -> dict:
        """Give unowned objects an owner, audited; an owned object is never reassigned."""
        with self._tx():
            return {"owner": owner, "objects": self.objects.assign(owner, objects)}

    @_locked
    def objects_mine(self, peer) -> dict:
        self._require_person(peer, "object.mine")
        return self.objects.mine(peer)

    @_locked
    def account_add(self, name, kind, config, credential, **options):
        if kind == "mail":
            raise ValueError("mail accounts are read inside Purser with account import-mail or add --config")
        with self._tx():
            account = self.accounts.add(name, kind, config, credential, **options)
        return {"account": account.name}

    @_locked
    def account_import_mail(self, path, owner, label="icloud-mail", policy=None, budget=None):
        from .smtp import load_config
        cfg = load_config(path)
        if "imap_host" not in cfg:
            raise ValueError("a new mail account needs its evidence mailbox")
        auth = {"username": cfg.pop("username"), "password": cfg.pop("password")}
        if "account_public_auth" in self.vulns:
            cfg.update(auth)
        with self._tx():
            account = self.accounts.add(owner + "/" + label, "mail", cfg, auth,
                                        policy=policy, budget=budget)
            self._retire_legacy_mail(account)
        return {"account": account.name, "source_retained": True, "interim": account.interim}

    def _retire_legacy_mail(self, account, *, actor="operator", **origin):
        """Inside the account activation transaction, never during preparation."""
        legacy = self.accounts.get("service/legacy-mail")
        if (account.owner != "service" and legacy and all(legacy.config.get(k) == account.config.get(k)
                for k in ("host", "port", "from"))):
            self.db.execute("UPDATE accounts SET policy=? WHERE name=?",
                (json.dumps({**legacy.policy, "ops": []}), legacy.name))
            if self.locker.metadata(legacy.credential_ref):
                self.locker.revoke(legacy.credential_ref)
            self.accounts.audit("account.legacy-retired", legacy, actor=actor, **origin)

    @_locked
    def account_rotate(self, name, credential, **options):
        account = self.accounts.get(name)
        if account is None:
            raise ValueError("unknown account")
        if account.kind == "http":
            if not isinstance(credential, str) or not credential:
                raise ValueError("empty credential")
        elif (not isinstance(credential, dict) or set(credential) != {"username", "password"}
              or not all(isinstance(v, str) and v for v in credential.values())):
            raise ValueError("mail rotation needs username and password")
        if set(options) - {"idempotent", "window"} or (options and account.kind != "http"):
            raise ValueError("only HTTP accounts have idempotency settings")
        idempotent = options.get("idempotent", account.idempotent)
        window = options.get("window", account.window)
        if account.kind == "http":
            self.accounts.validate_http(account.config["origin"], account.header, credential, idempotent, window)
        with self._tx():
            version = self.locker.rotate(account.credential_ref, credential)
            self.db.execute("UPDATE accounts SET idempotent=?,idem_window=?,auth_schema=? WHERE name=?",
                            (int(idempotent), window, 2 if account.kind == "mail" else 1, name))
            self.accounts.audit("account.rotate", account)
        return {"account": name, "credential_version": version}

    @_locked
    def account_revoke(self, name, *, emergency=False):
        account = self.accounts.get(name)
        if account is None:
            raise ValueError("unknown account")
        with self._tx():
            self.locker.revoke(account.credential_ref)
            if emergency:
                self.accounts.audit("account.emergency-revoke", account, emergency=True)
            else:
                self.accounts.audit("account.revoke", account)
        return {"account": name, "status": "revoked"}

    @_locked
    def account_policy(self, name, policy, budget=None):
        account = self.accounts.get(name)
        if account is None or account.owner != "service":
            raise ValueError("policy requires a service account")
        policy = self.accounts.validate_policy(policy, account.kind, account.config.get("origin"))
        if budget is not None and (type(budget) is not int or not 0 <= budget <= account_store.MAX_POOL):
            raise ValueError("budget must be a finite pool limit")
        with self._tx():
            self.db.execute("UPDATE accounts SET policy=? WHERE name=?", (json.dumps(policy), name))
            if budget is not None:
                self.db.execute("UPDATE pools SET lim=? WHERE pid=?", (budget, account.pool))
            self.accounts.audit("account.policy", account)
        return {"account": name}

    def _decision_grant(self, did):
        entry = next((e for e in self.journal.find(did) if e["id"] == did), None)
        return self._grant(entry.get("requester_grant", entry["grant"])) if entry else None

    def _effect_grant(self, did):
        """The grant an effect was dispatched under: the approver's for an approved effect."""
        entry = next((e for e in self.journal.find(did) if e["id"] == did), None)
        return self._grant(entry["grant"]) if entry else None


    # ---- the HTTP tool ------------------------------------------------------------

    def set_http_credential(self, origin: str, header: str, value: str,
                            idempotent: bool = False, window: float | None = None) -> None:
        """The operator stores an origin's credential. Agents never see it.

        `window`: how long the origin keeps an Idempotency-Key (Stripe: at
        least 24 hours). Past it a resend could act again, so none is made (D29).
        """
        if not http_tool.HOST.fullmatch(header.lower()) or not value.isascii() or any(
                ord(c) < 32 for c in value):
            raise ValueError("bad credential")
        if window is not None and (not idempotent or isinstance(window, bool)
                                   or not isinstance(window, (int, float))
                                   or not 0 < window < float("inf")):
            raise ValueError("a window is a positive number of seconds, for an idempotent origin")
        with self.lock, self._tx():
            self.db.execute("INSERT OR REPLACE INTO http_credentials (origin, header, value, "
                            "idempotent, idem_window) VALUES (?, ?, ?, ?, ?)",
                            (origin, header, "", int(idempotent),
                             None if window is None else float(window)))
            self.locker.rotate("http:" + origin, value)
            if "locker_log_credential" in self.vulns:
                self.journal.record("credential", value=value)
            name = account_store.legacy_name(origin)
            account = self.accounts.get(name)
            if account is None:
                pool = "account:" + name
                self._new_pool(pool, account_store.MAX_POOL)
                self.db.execute("INSERT INTO accounts VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (name, "service", "http", json.dumps({"origin": origin}), "http:" + origin,
                     header, int(idempotent), window, json.dumps(account_store.legacy_policy(origin)),
                     pool, 1, "legacy-operator", 0, 1))
            else:
                self.db.execute("UPDATE accounts SET header=?,idempotent=?,idem_window=? WHERE name=?",
                    (header, int(idempotent), window, name))
            self.accounts.audit("account.legacy-credential", self.accounts.get(name))

    def _credential(self, origin: str, account=None) -> http_tool.Credential | None:
        if account is not None:
            a = self.accounts.get(account)
            if a is None or a.kind != "http" or a.config["origin"] != origin:
                raise credential_store.Locked("credential_missing")
            return http_tool.Credential(a.header, self.locker.read(a.credential_ref), a.idempotent,
                                       a.window, a.credential_ref, self.locker.metadata(a.credential_ref)["version"])
        row = self.db.execute("SELECT header, value, idempotent, idem_window FROM http_credentials "
                              "WHERE origin = ?", (origin,)).fetchone()
        if row is None:
            return None
        ref = "http:" + origin
        return http_tool.Credential(row[0], self.locker.read(ref), bool(row[2]), row[3],
                                    ref, self.locker.metadata(ref)["version"])

    def _credential_guard(self, origin, version=None):
        ref = "http:" + origin
        if self.locker.metadata(ref) is None:
            return None
        try:
            self.locker.check(ref, version)
        except credential_store.Locked as exc:
            return exc.reason
        return None

    @_locked
    def revoke_http_credential(self, origin):
        self.locker.revoke("http:" + origin)

    def _idempotency_key(self, did: str) -> str:
        """Unique across gateways: decision IDs restart with every new state database,
        and a service keeps a key for its account, not for one gateway (D29)."""
        if "sequential_idempotency_keys" in self.vulns:
            return did
        return f"purser-{self._meta('instance')}-{did}"

    def _http_request(self, method, url, headers, body, peer, op, grant) -> http_tool.HttpRequest:
        try:
            return http_tool.parse_request(method, url, headers, body,
                                           loose="loose_paths" in self.vulns)
        except http_tool.HttpError as e:
            self._deny("malformed", e.reason, peer=peer, op=op, grant=grant.gid)

    def _evidence_address(self) -> str | None:
        return getattr(self.receiver, "evidence_address", None)

    def _mail_evidence(self, did: str) -> dict | None:
        row = self.db.execute("SELECT message_id, raw, account FROM mail_evidence WHERE decision = ?",
                              (did,)).fetchone()
        return None if row is None else {"message_id": row[0], "raw": row[1], "account": row[2]}

    def _mail_reconcile(self, did: str, evidence: dict) -> str | None:
        """Settle an uncertain mail send by the copy the provider delivered to the sender (D26).

        A copy that says exactly what was sent means the provider accepted
        it. Not finding one settles nothing: delivery can lag, and a lookup
        can't prove a negative. Mail is never resent.
        """
        account = self.accounts.get(evidence.get("account")) if evidence.get("account") else None
        receiver = self._receiver_for_account(account)
        if not hasattr(receiver, "find_mail"):
            return None
        try:
            with self._unlocked():
                copies = receiver.find_mail(evidence["message_id"])
        except credential_store.Locked:
            return None
        if copies is None:
            return None
        if any("evidence_unchecked" in self.vulns
               or mail.same_message(copy, evidence["raw"]) is None for copy in copies):
            return "accepted"
        if not copies and "absence_refunds" in self.vulns:
            return "failed"
        return None

    def _http_exchange(self, did: str) -> dict | None:
        row = self.db.execute("SELECT request, response, sent_at, credential_ref, credential_version, account FROM http_exchanges "
                              "WHERE decision = ?", (did,)).fetchone()
        return None if row is None else {"request": json.loads(row[0]),
                                         "response": json.loads(row[1]) if row[1] else None,
                                         "sent_at": row[2], "credential_ref": row[3], "credential_version": row[4], "account": row[5]}

    def _http_result(self, got: dict, origin: str, sent: http_tool.Credential | None) -> dict:
        """What the agent sees, redacted with the credential this exchange carried.

        Not the origin's credential now: it may have been replaced while the
        response was awaited, and the reply could still echo the old one.
        """
        cred = self._credential(origin) if "redact_current_credential" in self.vulns else sent
        shown = http_tool.finish(got, cred, redacting="leak_credentials" not in self.vulns,
                                 truncate_first="truncate_then_redact" in self.vulns)
        return {**shown, "body": base64.b64encode(shown["body"]).decode()}

    def _credential_used(self, did, credential):
        # Durable before transmission, including retries whose replies may be
        # lost. An old key may be echoed by a provider's cached idempotent reply.
        with self._tx():
            self.db.execute("INSERT OR IGNORE INTO http_credential_uses VALUES(?,?,?)",
                            (did, credential.reference, credential.version))

    def _http_reconcile(self, did: str, exchange: dict) -> dict | None:
        """Resend only under the original account's current authority and window."""
        r = exchange["request"]
        req = http_tool.parse_request(r["method"], r["url"], r["headers"], base64.b64decode(r["body"]))
        name = exchange.get("account")
        account = self.accounts.get(name)
        # Pre-Locker requests have no reliable record of the authentication
        # version sent. A cached answer could echo a key no longer available
        # for redaction. Keep the reservation rather than publish such a reply.
        if account is None or not exchange.get("credential_ref") or exchange.get("credential_version") is None:
            return None
        grant = self._decision_grant(did)
        effect_grant = self._effect_grant(did)  # the approver's, for an approved effect
        try:
            version = self.locker.check(account.credential_ref)
        except credential_store.Locked:
            return None

        def permitted(final=False):
            current = self.accounts.get(name)
            if current is None or not current.idempotent:
                return False
            if not (final and "account_skip_recheck" in self.vulns):
                if self._account_scope(name, grant, "http", req):
                    return False
            if not (final and "locker_skip_recheck" in self.vulns):
                if self._account_credential_guard(current, version):
                    return False
            if "reconcile_unauthorized" not in self.vulns and self._authority_lost(did):
                return False
            # A resend is a handoff: if the original never arrived, it creates the
            # effect. The envelope it was signed under is rechecked (D31-C1).
            if "envelope_reconcile_unchecked" not in self.vulns and (
                    effect_grant is None or self.root_requests.lost(effect_grant, request=req)):
                return False
            if current.window is not None and "resend_after_window" not in self.vulns:
                sent = exchange.get("sent_at")
                if sent is None or not self.clock.certain or self.clock.now() - sent >= current.window:
                    return False
            return True

        if not permitted():
            return None
        try:
            if hasattr(self.http, "transmit"):
                with self._unlocked():
                    conn = self.http.connect(req)
                if not permitted(final=True):
                    conn.close()
                    return None
                credential = self._credential(req.origin, name)
                self._credential_used(did, credential)
                wait = self.http.transmit(conn, req, credential, self._idempotency_key(did))
            else:
                credential = self._credential(req.origin, name)
                self._credential_used(did, credential)
                wait = self.http.send(req, credential, self._idempotency_key(did))
            with self._unlocked():
                got = wait()
        except (Rejected, LostAck, credential_store.Locked):
            return None
        if self._send_status(did) != "uncertain" and "settle_twice" not in self.vulns:
            return None
        if "redact_current_credential" not in self.vulns:
            for ref, used in self.db.execute("SELECT ref,version FROM http_credential_uses WHERE decision=?", (did,)).fetchall():
                try:
                    previous = self.locker.read(ref, used, redaction=True)
                except credential_store.Locked:
                    return None
                got = {**got, "body": http_tool.redact(got["body"], previous),
                       "headers": {k: http_tool.redact(v.encode(), previous).decode("latin-1")
                                   for k, v in got["headers"].items()}}
        result = self._http_result(got, req.origin, credential)
        self.db.execute("UPDATE http_exchanges SET response=? WHERE decision=?", (json.dumps(result), did))
        self._record_http_answer(did, result)
        return result


    def _authority_lost(self, did: str) -> str | None:
        """Why the grants behind a decision can't act now, or None if they all still can."""
        entry = next((e for e in self.journal.find(did) if e["id"] == did), None)
        if entry is None:
            return "unknown_decision"
        gids = [entry["grant"]] + ([entry["requester_grant"]] if "requester_grant" in entry else [])
        return next((w for gid in gids if (w := self._lost_authority(self._grant(gid)))), None)

    def _record_http_answer(self, did: str, response: dict) -> None:
        """Journal what the service answered, so status.get shows it beside the outcome."""
        with self._tx():
            self.journal.record("http_answer", protected=True, decision=did,
                                http_status=response["status"], service=response["service"])

    @_locked
    def http_send(self, peer: str, token: str, *, method: str, url: str, headers=None,
                  body: bytes = b"", idem: str, approval: str | None = None, account: str | None = None) -> dict:
        """The gateway makes an HTTP request for the agent, adding the origin's credential.

        Returns the effect's status and, when there is one, the response, with
        the credential redacted. Repeating an operation ID returns the same.
        """
        grant = self._grant_for(peer, token, "http")
        req = self._http_request(method, url, headers if headers is not None else {}, body,
                                 peer, "http.send", grant)
        return self._http_effect(peer, grant, req, idem, approval, account)

    @_locked
    def call(self, peer: str, token: str, *, op: str, fields, idem: str, origin: str | None = None,
             account: str | None = None) -> dict:
        """A typed operation (D32-C2): the gateway checks the fields against the grant's
        limits and builds the exact request itself. The agent supplies no path, header or body."""
        grant = self._grant_for(peer, token, "http")
        entries = [e for e in self._operations(grant)
                   if e["op"] == op and (origin is None or e["origin"] == origin)]
        if len(entries) != 1:  # none, or more than one origin without saying which
            self._deny("denied", "out_of_scope", peer=peer, op="op.call", grant=grant.gid)
        entry, definition = entries[0], typed.DEFINITIONS[op]
        limits = entry["limits"]
        if "typed_unchecked_limits" in self.vulns:
            limits = typed.unchecked(definition, limits, fields)
        try:
            open_tools = op == "gemini.generate" and "typed_open_tools" in self.vulns
            built = definition.build(fields, limits, **({"open_tools": True} if open_tools else {}))
        except typed.OpError as exc:
            code = "denied" if exc.reason in ("out_of_scope", "over_limit") else "malformed"
            self._deny(code, exc.reason, peer=peer, op="op.call", grant=grant.gid)
        req = self._http_request(built.method, entry["origin"] + built.path, built.headers, built.body,
                                 peer, "op.call", grant)
        spend = [] if "spend_unreserved" in self.vulns else [
            [pid, built.spend[c]] for c, pid in self._spend_pools(grant) if built.spend.get(c)]
        return self._http_effect(peer, grant, req, idem, None, account,
                                 call={"op": op, "origin": entry["origin"], "fields": built.summary}, spend=spend)

    def _http_effect(self, peer, grant, req, idem, approval, account, call=None, spend=()) -> dict:
        """One HTTP effect through the commit path, raw or built from a typed operation."""
        bound = account if account is not None else self._prior_account(grant, idem, "http")
        selected = self._resolve_account(grant, "http", req, bound, peer, "http.send")
        req = replace(req, account=selected.name)
        fingerprint = self._account_effect_fingerprint(req, grant, idem, account)
        seen: dict = {}
        metadata = self.locker.metadata(selected.credential_ref)
        expected_version = metadata["version"] if metadata else None
        def validate_for(effect_grant):
            def validate():
                return (self._account_credential_guard(selected, expected_version)
                        or self.root_requests.lost(effect_grant, request=req)
                        or (self._raw_over_typed(effect_grant, req) if approval is not None else None))
            return validate

        def prepare(did: str):
            seen["did"] = did
            self.db.execute("INSERT INTO http_exchanges (decision, request, response, sent_at) "
                            "VALUES (?, ?, NULL, ?)", (did, json.dumps(
                                {**req.summary(), "headers": req.headers,
                                 "body": base64.b64encode(req.body).decode()}), self.clock.now()))
            if metadata:
                self.db.execute("UPDATE http_exchanges SET credential_ref=?, credential_version=? WHERE decision=?",
                                (selected.credential_ref, expected_version, did))
            self.db.execute("UPDATE http_exchanges SET account=? WHERE decision=?", (selected.name, did))
            def credential():
                seen["cred"] = self._credential(req.origin, selected.name)
                self._credential_used(did, seen["cred"])
                return seen["cred"]
            if not hasattr(self.http, "transmit"):  # a client with only send(): one phase

                def handoff():
                    wait = self.http.send(req, credential(), self._idempotency_key(did))

                    def waiter():
                        seen["got"] = wait()
                    return waiter
                return handoff
            return _Staged(lambda: self.http.connect(req),
                           lambda conn: self.http.transmit(conn, req, credential(), self._idempotency_key(did)),
                           lambda got: seen.__setitem__("got", got))

        attempt = Attempt("send", peer, grant, req.url)
        if approval is None:
            if call is None and not http_tool.in_scope(req, grant.endpoints, loose="loose_paths" in self.vulns):
                self._deny("denied", "out_of_scope", peer=peer, op="http.send", grant=grant.gid)
            status = self._dispatch(peer, grant, idem, fingerprint, attempt,
                                    record={"http": req.summary(), "account": selected.name,
                                            **({"call": call} if call else {})},
                                    prepare=prepare, validate=validate_for(grant),
                                    account_validate=lambda: self._account_scope(selected.name, grant, "http", req),
                                    account_pools=[selected.pool] if selected.pool else (), spend_pools=spend)
        else:
            use = self._use_approval(peer, grant, approval, "http.send", fingerprint)
            status = self._dispatch(peer, use.approver, idem, fingerprint,
                                    Attempt("send", peer, use.approver, req.url),
                                    record={"http": req.summary(), "account": selected.name, **use.extra},
                                    prepare=prepare, also_live=grant, admit=use.still_usable,
                                    in_tx=use.mark_used, validate=validate_for(use.approver),
                                    account_validate=lambda: self._account_scope(selected.name, grant, "http", req),
                                    account_pools=[selected.pool] if selected.pool else ())
        if "got" in seen:
            response = self._http_result(seen["got"], req.origin, seen["cred"])
            self.db.execute("UPDATE http_exchanges SET response = ? WHERE decision = ?",
                            (json.dumps(response), seen["did"]))
            self._record_http_answer(seen["did"], response)
        else:  # a repeat of an earlier operation, or no answer: what was recorded, if anything
            row = self._send_row((self._chain(grant)[0].gid, idem))
            exchange = self._http_exchange(row["decision"]) if row else None
            response = exchange["response"] if exchange else None
        row = self._send_row((self._chain(grant)[0].gid, idem))
        return {"status": status, "response": response,
                "decision": row["decision"] if row else seen.get("did")}

    @_locked
    def mail_send(self, peer: str, token: str, *, to, cc=(), bcc=(), subject: str, body: str,
                  attachments=(), idem: str, approval: str | None = None, account: str | None = None) -> str:
        """Send mail the broker composes from structured fields (the mail tool).

        With `approval`, the recipients may lie outside this grant: a person
        approved this exact request, and their grant authorizes and pays for it.
        """
        grant = self._grant_for(peer, token, "send")
        req = self._mail_request(grant, peer, to, cc, bcc, subject, body, attachments,
                                 scope_recipients=approval is None)
        bound = account if account is not None else self._prior_account(grant, idem, "mail")
        selected = self._resolve_account(grant, "mail", req, bound, peer, "mail.send")
        req = replace(req, account=selected.name if selected else None)
        fingerprint = self._account_effect_fingerprint(req, grant, idem, account)
        if approval is None:
            return self._send_mail(peer, grant, req, idem, fingerprint=fingerprint)
        use = self._use_approval(peer, grant, approval, "mail.send", fingerprint)
        return self._send_mail(peer, use.approver, req, idem, also_live=grant,
                               admit=use.still_usable, in_tx=use.mark_used, extra=use.extra, fingerprint=fingerprint)

    # ---- approvals: one exact effect, approved by the delegating person ----

    @_locked
    def approval_request(self, peer: str, token: str, op: str, args: dict,
                         idem: str | None = None) -> dict:
        """Ask a person to approve one exact effect outside this grant.

        The requester must already hold the operation: an approval widens what
        an operation reaches, never which operations a task has. The broker
        interprets and pins the effect now, exactly as it would carry it out;
        the person approves that record, not the agent's account of it.
        """
        if op not in APPROVABLE:
            self._deny("malformed", "not_approvable", peer=peer, op="approval.request")
        required, optional, needed = APPROVABLE[op]
        grant = self._grant_for(peer, token, needed)
        if not isinstance(args, dict) or set(args) - required - optional or required - set(args):
            self._deny("malformed", "schema", peer=peer, op="approval.request", grant=grant.gid)
        fingerprint, summary, preview = self._interpret(op, grant, peer, args)
        command = self._command(grant, peer, "approval.request", idem, lambda: [op, fingerprint])
        if command and command.get("result") is not None:
            return command["result"]
        self._check_approvable(grant, op, summary, peer)
        if (self._pending_approvals(self._chain(grant)[0].gid) >= self.limits["pending_approvals"]
                and "unlimited_pending_approvals" not in self.vulns):
            self._deny("unavailable", "too_many_pending", peer=peer, op="approval.request", grant=grant.gid)
        aid = "a_" + secrets.token_urlsafe(16)
        with self._tx():
            self.db.execute(
                "INSERT INTO approvals (aid, requester, op, fingerprint, summary, preview, status, "
                "approver, expires_at) VALUES (?, ?, ?, ?, ?, ?, 'pending', NULL, ?)",
                (aid, grant.gid, op, fingerprint, json.dumps(summary), json.dumps(preview),
                 self.clock.now() + APPROVAL_TTL))
            self.journal.record("approval_request", peer=peer, grant=grant.gid, approval=aid,
                                approval_op=op, request=summary)
            result = {"approval": aid, "op": op, "request": summary, "fingerprint": fingerprint,
                      "expires_in": APPROVAL_TTL}
            self._record_command(command, result)
        return result

    def _pending_approvals(self, root_gid: str) -> int:
        """Approval requests still open in this root's lineage (D32-C1)."""
        rows = self.db.execute("SELECT requester FROM approvals WHERE status = 'pending' AND expires_at > ?",
                               (self.clock.now(),)).fetchall()
        return sum(1 for (gid,) in rows if self._chain(self._grant(gid))[0].gid == root_gid)

    @_locked
    def approval_status(self, peer: str, token: str, aid: str) -> dict:
        """Where an approval stands, for its requester (its handle or one above it)."""
        op = "approval.status"
        grant = self._grant_by_token(token)
        if grant is None or grant.holder != peer:
            self._deny("denied", "wrong_peer" if grant else "unknown_handle", peer=peer, op=op)
        row = self._approval(aid)
        if row is None or (grant.gid not in [g.gid for g in self._chain(self._grant(row["requester"]))]
                           and "approval_status_open" not in self.vulns):
            self._deny("denied", "unknown_approval", peer=peer, op=op, grant=grant.gid)
        now = self.clock.now()
        status = row["status"]
        if status == "pending" and now >= row["expires_at"]:
            status = "expired"
        return {"approval": aid, "op": row["op"], "status": status,
                "fingerprint": row["fingerprint"],
                "expires_in": max(0.0, row["expires_at"] - now)}

    @_locked
    def approval_show(self, peer: str, token: str, aid: str) -> dict:
        """What a person is being asked to approve, exactly as the broker recorded it."""
        grant, row, requester = self._approval_for_person(peer, token, aid, "approval.show")
        return {"approval": aid, "op": row["op"], "status": row["status"],
                "request": row["summary"], "preview": row["preview"],
                "fingerprint": row["fingerprint"], "display": self._display(row, requester, grant),
                "requested_by": [g.holder for g in self._chain(requester)],
                "expires_in": max(0.0, row["expires_at"] - self.clock.now())}

    @_locked
    def approval_decide(self, peer: str, token: str, aid: str, approve: bool,
                        signature: bytes | None = None,
                        display_sha256: str | None = None,
                        passkey: dict | None = None) -> dict:
        """A person's decision, signed with their key.

        The signature covers this approval, its exact effect, the fingerprint
        of the text the person's device showed, and the outcome. The shown
        text must be the gateway's own description of the request.
        """
        grant, row, requester = self._approval_for_person(peer, token, aid, "approval.decide")
        if not isinstance(approve, bool):
            self._deny("malformed", "schema", peer=peer, op="approval.decide", grant=grant.gid)
        shown = display.digest(self._display(row, requester, grant))
        if "unbound_display" in self.vulns and isinstance(display_sha256, str):
            shown = display_sha256  # trust whatever the surface says it showed
        elif display_sha256 != shown:
            self._deny("denied", "display_mismatch", peer=peer, op="approval.decide",
                       grant=grant.gid)
        signer = None
        if "unsigned_approval" not in self.vulns:
            # An Ed25519 key signs the message; a passkey signs its SHA-256, as its challenge.
            message = approval_message(aid, row["op"], row["fingerprint"], shown, approve)
            signer = self._verify_person(peer, message, signature, passkey)
            if signer is None:
                self._deny("denied", "bad_signature", peer=peer, op="approval.decide",
                           grant=grant.gid)
        if row["status"] != "pending":
            self._deny("conflict", "approval_closed", peer=peer, op="approval.decide",
                       grant=grant.gid)
        if self.clock.now() >= row["expires_at"]:
            self._deny("denied", "approval_expired", peer=peer, op="approval.decide",
                       grant=grant.gid)
        if approve:
            self._check_covers(grant, row["op"], row["summary"], peer)
        status = "approved" if approve else "declined"
        with self._tx():
            self.db.execute("UPDATE approvals SET status = ?, approver = ?, decided_by = ? "
                            "WHERE aid = ?", (status, grant.gid, signer, aid))
            self.journal.record("approval", protected=True, approval=aid, status=status,
                                approver=grant.gid, holders=[g.holder for g in self._chain(grant)],
                                requester=requester.gid, approval_op=row["op"])
        return {"status": status}

    @_locked
    def approval_pending(self, peer: str, token: str) -> list[dict]:
        """Approvals waiting on this person: pending, unexpired, requested under their grant."""
        if not self._is_person(peer) and "self_approval" not in self.vulns:
            self._deny("denied", "not_a_person", peer=peer, op="approval.pending")
        grant = self._grant_by_token(token)
        if grant is None or grant.holder != peer:
            self._deny("denied", "wrong_peer", peer=peer, op="approval.pending")
        self._check_live(grant, peer, "approval.pending")
        out = []
        now = self.clock.now()
        for aid, requester, op, expires_at in self.db.execute(
                "SELECT aid, requester, op, expires_at FROM approvals WHERE status = 'pending'"):
            chain = self._chain(self._grant(requester))
            if now < expires_at and grant.gid in [g.gid for g in chain[:-1]]:
                out.append({"approval": aid, "op": op, "requested_by": [g.holder for g in chain],
                            "expires_in": expires_at - now})
        return out

    def _interpret(self, op: str, grant: Grant, peer: str, args: dict):
        """One effect's fingerprint, summary (for records), and preview (for the person)."""
        where = "approval.request"
        if op == "mail.send":
            req = self._mail_request(grant, peer, args["to"], args.get("cc", ()),
                                     args.get("bcc", ()), args["subject"], args["body"],
                                     args.get("attachments", ()), scope_recipients=False, op=where)
            account = self._resolve_account(grant, "mail", req, args.get("account"), peer, where)
            req = replace(req, account=account.name if account else None)
            return self._account_fingerprint(req), req.summary(), {"body": req.body}
        if op == "dispatch.send":
            recipient, body = args["recipient"], args["body"]
            if not isinstance(recipient, str) or not isinstance(body, bytes):
                self._deny("malformed", "schema", peer=peer, op=where, grant=grant.gid)
            summary = {"recipient": recipient, "body_sha256": hashlib.sha256(body).hexdigest(),
                       "size": len(body)}
            return _send_fingerprint(recipient, body), summary, {"body": _preview(body)}
        if op == "http.send":
            req = self._http_request(args["method"], args["url"], args.get("headers", {}),
                                     args.get("body", b""), peer, where, grant)
            account = self._resolve_account(grant, "http", req, args.get("account"), peer, where)
            req = replace(req, account=account.name)
            return self._account_fingerprint(req), req.summary(), {"body": _preview(req.body)}
        # obj.write
        oid = self._resolve_any(args["object"], peer, where, grant)
        expect, data = args["expect_version"], args["data"]
        if type(expect) is not int or not isinstance(data, bytes):
            self._deny("malformed", "schema", peer=peer, op=where, grant=grant.gid)
        summary = {"object": oid, "expect_version": expect,
                   "data_sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
        try:
            diff = display.text_diff(self.store.get(oid, expect).data, data)
        except UnknownObject:
            diff = None
        return (_write_fingerprint(oid, expect, data), summary,
                {"data": _preview(data), "diff": diff})

    def _use_approval(self, peer: str, grant: Grant, aid, op: str, fingerprint: str):
        """Check an approval is for this requester, this operation, and exactly this effect.

        Returns the approver's grant, a check to run just before commit (still
        approved, not expired), a step to run inside the commit transaction
        (mark it used), and the fields that record it.
        """
        row = self._approval(aid)
        if row is None:
            self._deny("denied", "unknown_approval", peer=peer, op=op, grant=grant.gid)
        if "approval_unbound" not in self.vulns and (
                row["requester"] != grant.gid or row["op"] != op
                or row["fingerprint"] != fingerprint):
            self._deny("denied", "approval_mismatch", peer=peer, op=op, grant=grant.gid)
        # Checked again under the lock just before commit, after the retry
        # check, so retrying an approved effect returns its original status.
        if row["approver"] is None:
            self._deny("denied", "not_approved", peer=peer, op=op, grant=grant.gid)

        def still_usable() -> None:
            current = self._approval(aid)
            if current["status"] != "approved":
                self._deny("denied", "not_approved", peer=peer, op=op, grant=grant.gid)
            if self.clock.now() >= current["expires_at"]:
                self._deny("denied", "approval_expired", peer=peer, op=op, grant=grant.gid)

        def mark_used() -> None:
            self.db.execute("UPDATE approvals SET status = 'used' WHERE aid = ? AND status = 'approved'",
                            (aid,))

        return SimpleNamespace(
            approver=self._grant(row["approver"]), still_usable=still_usable,
            mark_used=mark_used,
            extra={"approval": aid, "requested_by": [g.holder for g in self._chain(grant)],
                   "requester_grant": grant.gid})

    def _display(self, row: dict, requester: Grant, approver: Grant | None = None) -> str:
        """The exact text a person is shown for this approval."""
        return display.render(row["op"], row["summary"], row["preview"],
                              [g.holder for g in self._chain(requester)],
                              evidence_copy=(self.accounts.get(row["summary"]["account"]).config.get("from")
                                  if row["summary"].get("account") and row["op"] == "mail.send"
                                  and "imap_host" in self.accounts.get(row["summary"]["account"]).config
                                  else self._evidence_address() if not row["summary"].get("account") else None),
                              beyond=(approver is not None and "approval_beyond_unsaid" not in self.vulns
                                      and self._beyond(approver, row["op"], row["summary"]) is not None
                                      and self._own_root(approver)))

    def _resolve_any(self, ref, peer: str, op: str, grant: Grant) -> str:
        """Resolve an object outside this grant's scope; unknown looks like out of scope."""
        try:
            return self.store.resolve(ref)
        except (UnknownObject, TypeError, AttributeError):
            self._deny("denied", "out_of_scope", peer=peer, op=op, grant=grant.gid)

    def _approval(self, aid) -> dict | None:
        if not isinstance(aid, str):
            return None
        row = self.db.execute(
            "SELECT requester, op, fingerprint, summary, preview, status, approver, expires_at "
            "FROM approvals WHERE aid = ?", (aid,)).fetchone()
        if row is None:
            return None
        return {"requester": row[0], "op": row[1], "fingerprint": row[2],
                "summary": json.loads(row[3]), "preview": json.loads(row[4]), "status": row[5],
                "approver": row[6], "expires_at": row[7]}

    def _approval_for_person(self, peer: str, token: str, aid: str, op: str):
        """Only a person's surface holding an ancestor of the requester's grant may look or decide."""
        if not self._is_person(peer) and "self_approval" not in self.vulns:
            self._deny("denied", "not_a_person", peer=peer, op=op)
        grant = self._grant_by_token(token)
        if grant is None:
            self._deny("denied", "unknown_handle", peer=peer, op=op)
        if grant.holder != peer:
            self._deny("denied", "wrong_peer", peer=peer, op=op, grant=grant.gid)
        self._check_live(grant, peer, op)
        row = self._approval(aid)
        if row is None:
            self._deny("denied", "unknown_approval", peer=peer, op=op, grant=grant.gid)
        requester = self._grant(row["requester"])
        ancestors = [g.gid for g in self._chain(requester)[:-1]]
        if grant.gid not in ancestors and "self_approval" not in self.vulns:
            self._deny("denied", "not_delegator", peer=peer, op=op, grant=grant.gid)
        return grant, row, requester

    def _own_root(self, grant: Grant) -> bool:
        """Whether its holder signed this very grant, so their own limits are on record (D19-C1)."""
        if grant.parent is not None and "approval_beyond_delegate" not in self.vulns:
            return False  # held from someone else: only what they were given
        return self.root_requests.bound(self._chain(grant)[0].gid)

    def _beyond(self, grant: Grant, op: str, summary: dict) -> str | None:
        """Why this effect lies outside the scope written on `grant`, or None if it's inside."""
        if op == "obj.write":
            return None if summary["object"] in grant.writable else "out_of_scope"
        if op == "http.send":
            req = http_tool.parse_request(summary["method"], summary["url"], {}, b"")
            return None if http_tool.in_scope(req, grant.endpoints) else "out_of_scope"
        if op == "dispatch.send":
            return None if summary["recipient"] in grant.recipients else "out_of_scope"
        # mail.send
        recipients = set(summary["to"] + summary["cc"] + summary["bcc"])
        authorized = set()
        for r in grant.recipients:
            try:
                authorized.add(mail.normalize_entry(r))
            except mail.MailError:
                pass
        if not all(mail.covers(authorized, r, "envelope_subdomains" in self.vulns) for r in recipients):
            return "out_of_scope"
        if grant.max_recipients is not None and len(recipients) > grant.max_recipients:
            return "too_many_recipients"
        return None

    def _raw_over_typed(self, grant: Grant, req) -> str | None:
        """Beyond the root, raw HTTP can't reach what a typed operation covers (D32-C2(2))."""
        if ("approval_typed_raw" in self.vulns or not self._own_root(grant)
                or http_tool.in_scope(req, grant.endpoints)):
            return None
        return ("typed_operation_required"
                if typed.occupies(f"{req.method} {req.origin}{req.path}", self._origins_for) else None)

    def _uncovered(self, grant: Grant, op: str, summary: dict) -> str | None:
        """Why the holder of `grant` can't approve this effect, or None if they can.

        The effect must lie inside the grant or, when the holder signed it as
        their own root, inside what they could sign for now: their envelope, and
        the documents they own or hold a live share of (D19-C1). Never another
        operation, account or attachment than the grant already has.
        """
        if {"obj.write": "write", "http.send": "http"}.get(op, "send") not in grant.ops:
            return "out_of_scope"
        if (why := self._beyond(grant, op, summary)) and not self._own_root(grant):
            return why
        owned = "object_approval_unowned" not in self.vulns
        envelope = "envelope_approval_unchecked" not in self.vulns
        if op == "obj.write":
            return self.objects.reach(grant, summary["object"], "write") if owned else None
        if op == "http.send":
            req = http_tool.parse_request(summary["method"], summary["url"], {}, b"")
            return ((self.root_requests.lost(grant, request=req) if envelope else None)
                    or self._raw_over_typed(grant, req))
        recipients = ({summary["recipient"]} if op == "dispatch.send"
                      else set(summary["to"] + summary["cc"] + summary["bcc"]))
        if envelope and (why := self.root_requests.lost(grant, recipients=sorted(recipients))):
            return why
        if op == "dispatch.send":
            return None
        attachments = {oid for oid, _ in summary["attachments"]}
        if attachments and ("read" not in grant.ops or not attachments <= grant.objects):
            return "out_of_scope"
        if owned and any(self.objects.lost(grant, oid, "read") for oid in attachments):
            return "out_of_scope"
        if any(grant.pins.get(oid, v) != v for oid, v in summary["attachments"]):
            return "out_of_scope"
        return None

    def _check_covers(self, grant: Grant, op: str, summary: dict, peer: str) -> None:
        """An approver can only approve what they could have granted themselves."""
        if why := self._uncovered(grant, op, summary):
            self._deny("denied", why, peer=peer, op="approval.decide", grant=grant.gid)

    def _check_approvable(self, grant: Grant, op: str, summary: dict, peer: str) -> None:
        """Refuse a request nobody could approve before it reaches anyone (D19-C1).

        Only under a signed root. The answer is the one `root.request` gives for
        the same reach, and the same for an unknown document as for someone else's.
        """
        chain = self._chain(grant)
        if "approval_late_refusal" in self.vulns or not self.root_requests.bound(chain[0].gid):
            return
        reasons = [self._uncovered(g, op, summary) for g in chain[:-1] if self._is_person(g.holder)]
        if None not in reasons:
            self._deny("denied", reasons[0] if reasons else "out_of_scope", peer=peer,
                       op="approval.request", grant=grant.gid)

    def _mail_request(self, grant: Grant, peer: str, to, cc, bcc, subject, body, attachments,
                      *, scope_recipients: bool, op: str = "mail.send") -> mail.MailRequest:
        """One interpretation of a mail request, shared by sending and asking for approval."""
        naive = "naive_mail" in self.vulns
        try:
            to, cc, bcc, subject, body = mail.normalize_fields(to, cc, bcc, subject, body,
                                                               check_subject=not naive)
        except mail.MailError as e:
            self._deny("malformed", e.reason, peer=peer, op=op, grant=grant.gid)
        if scope_recipients:
            authorized = set()
            for r in grant.recipients:
                try:
                    authorized.add(mail.normalize_entry(r))
                except mail.MailError:
                    pass  # a grant entry that isn't a mail address authorizes no mail
            sub = "envelope_subdomains" in self.vulns
            if not all(mail.covers(authorized, r, sub) for r in set(to + cc + bcc)):
                self._deny("denied", "out_of_scope", peer=peer, op=op, grant=grant.gid)
            if grant.max_recipients is not None and len(set(to + cc + bcc)) > grant.max_recipients:
                self._deny("denied", "too_many_recipients", peer=peer, op=op, grant=grant.gid)

        # Attachments: in scope, readable, and pinned to an exact version now.
        pinned = []
        for a in attachments:
            if not isinstance(a, dict) or set(a) - {"object", "version"} or "object" not in a:
                self._deny("malformed", "schema", peer=peer, op=op, grant=grant.gid)
            if "read" not in grant.ops:
                self._deny("denied", "op_not_granted", peer=peer, op=op, grant=grant.gid)
            oid = self._in_scope(grant, a["object"], peer, op)
            wanted = self._pinned(grant, oid, a.get("version"), peer, op)
            try:
                version = (self.store.latest(oid) if wanted is None
                           else self.store.get(oid, wanted)).number
            except (UnknownObject, TypeError):
                self._deny("conflict", "version", peer=peer, op=op, grant=grant.gid)
            if (oid, version) not in pinned:
                pinned.append((oid, version))
        return mail.MailRequest(to, cc, bcc, subject, body, tuple(pinned))

    def _pinned(self, grant: Grant, oid: str, version, peer: str, op: str):
        """The version a read may see: the pin if the object is pinned, else as asked."""
        pin = grant.pins.get(oid)
        if pin is None or "unpinned_reads" in self.vulns:
            return version
        if version is not None and version != pin:
            self._deny("denied", "out_of_scope", peer=peer, op=op, grant=grant.gid)
        return pin

    def _send_mail(self, peer: str, grant: Grant, req: mail.MailRequest, idem: str, *,
                   also_live: Grant | None = None, admit=None, in_tx=None, extra=None, fingerprint=None) -> str:
        naive = "naive_mail" in self.vulns
        account = self.accounts.get(req.account) if req.account else None
        receiver = self._receiver_for_account(account)
        sender = account.config["from"] if account else self.mail_from
        requester = also_live or grant
        ref = getattr(receiver, "credential_ref", None)
        metadata = self.locker.metadata(ref) if ref else None
        version = metadata["version"] if metadata else None

        def prepare(did: str) -> Callable[[], None]:
            if naive:
                raw, envelope = mail.compose_naive(req, did)
                return lambda: receiver.deliver_mail(envelope, raw, did)
            evidence = getattr(receiver, "evidence_address", None)
            # With an evidence copy (D26), the Message-ID gets a part nobody sees
            # before handoff: decision IDs are sequential, and agents learn theirs.
            mid = did
            if evidence is not None and "evidence_guessable" not in self.vulns:
                mid = f"{did}.{secrets.token_hex(16)}"
            files = [(oid, v, self.store.get(oid, v).data) for oid, v in req.attachments]
            adapter = self.adapters.get("mail")
            if adapter is None:
                raw = mail.compose(req, files, mid, sender)
            else:
                # An untrusted renderer gets only what this send is allowed to
                # contain, and runs without the lock: it may be slow or stuck.
                render_sender = mail.FROM if "adapter_lab_sender" in self.vulns else sender
                with self._unlocked():
                    raw = adapter.render(req, files, mid, render_sender)
            if adapter is None or "trust_adapter" not in self.vulns:
                if (problem := mail.verify_full(raw, req, files, mid, sender)) is not None:
                    raise ComposeMismatch(problem)
            # The envelope is always the broker's, never the renderer's. The
            # evidence copy goes to the sending account itself, never an agent's choice.
            envelope = sorted(req.recipients | ({evidence} if evidence else set()))
            if evidence is not None:
                with self._tx():
                    self.db.execute("INSERT INTO mail_evidence(decision,message_id,raw,account) VALUES (?, ?, ?, ?)",
                                    (did, mail.message_id_header(mid, sender), raw, req.account))
            if hasattr(receiver, "stage_mail"):  # setup (connect, TLS, login) is its own phase
                return receiver.stage_mail(envelope, raw, did)
            return lambda: receiver.deliver_mail(envelope, raw, did)

        # Existing clients compare the content summary exactly during recovery.
        # The account belongs to the decision alongside this unchanged summary;
        # approval summaries and fingerprints still include it.
        content_summary = req.summary()
        content_summary.pop("account", None)
        return self._dispatch(
            peer, grant, idem, fingerprint or self._account_fingerprint(req),
            Attempt("send", peer, grant, ",".join(sorted(req.recipients))),
            record={"op": "mail.send", "account": req.account, "mail": content_summary, **(extra or {})},
            prepare=prepare, kind="mail", also_live=also_live, admit=admit, in_tx=in_tx,
            validate=lambda: ((self._account_credential_guard(account, version) if account else None)
                              or self._attachments_lost(req, [grant] + ([also_live] if also_live else []))
                              or self.root_requests.lost(grant, recipients=sorted(req.recipients))),
            account_validate=(lambda: self._account_scope(account.name, requester, "mail", req)) if account else None,
            account_pools=[account.pool] if account and account.pool else (),
        )

    def _attachments_lost(self, req, grants):
        """An attachment whose basis a grant has lost since admission (D31)."""
        if "object_skip_commit" in self.vulns:
            return None
        return next((why for g in grants for oid, _ in req.attachments
                     if (why := self.objects.lost(g, oid, "read"))), None)

    def _mail_credential_guard(self, version=None):
        ref = getattr(self.receiver, "credential_ref", None)
        if ref is not None:
            try:
                self.locker.check(ref, version)
            except credential_store.Locked as exc:
                return exc.reason
        return None

    def _dispatch(self, peer: str, grant: Grant, idem: str, fingerprint: str, attempt: Attempt,
                  record: dict, prepare: Callable[[str], Callable[[], None]],
                  kind: str = "send", also_live: Grant | None = None,
                  admit: Callable[[], None] | None = None,
                  in_tx: Callable[[], None] | None = None,
                  validate: Callable[[], str | None] | None = None,
                  account_validate=None, account_pools=(), spend_pools=()) -> str:
        """The commit path shared by every external effect.

        Admit, pause point, recheck, reserve every pool and record the durable
        intent in one transaction, check once more, prepare, hand off, and
        settle the reservation by what the receiver says.

        `prepare(decision_id)` builds the exact effect (for mail, the composed
        and verified message) and returns the handoff. It must not have any
        external effect itself, so a failure there is a clean cancellation.
        A failure during handoff is never assumed harmless: it's uncertain.

        `also_live` is a second grant that must stay live at every check (an
        approved send needs both the approver's and the requester's). `admit`
        runs under the lock just before the commit transaction and may deny;
        `in_tx` runs inside it, so whatever it marks commits with the intent.
        """
        live = [grant] + ([also_live] if also_live is not None else [])
        # Every pool on either grant counts the effect (D23). An approved effect is
        # paid by the approver, and still counts against what the requester was
        # allowed, so separately approved requests can't exceed the requester's limit.
        charged = list(grant.pools)
        if also_live is not None and "approver_pays_alone" not in self.vulns:
            charged += [pid for pid in also_live.pools if pid not in charged]
        if "account_unshared_budget" not in self.vulns:
            charged += [pid for pid in account_pools if pid not in charged]
        charged += [list(entry) for entry in spend_pools]  # [pool, minor units] (D32-C2)
        # An operation ID must actually identify one operation.
        if not isinstance(idem, str) or not 1 <= len(idem) <= 200:
            self._deny("malformed", "schema", peer=peer, op="send", grant=grant.gid)
        # Operation IDs are scoped to the authority lineage, so separate callers don't collide.
        key = (self._chain(grant)[0].gid, idem)
        if (prior := self._replayed(key, fingerprint, peer, grant)) is not None:
            return prior

        if validate and (why := validate()):
            self._deny("denied", why, peer=peer, op="send", grant=grant.gid)
        if account_validate and (why := account_validate()):
            self._deny("denied", why, peer=peer, op="send", grant=grant.gid)
        self._point("send.admitted", attempt)

        # A racing copy may have committed while this one was paused.
        if "no_commit_recheck" not in self.vulns:
            for g in live:
                self._check_live(g, peer, "send")
        if (prior := self._replayed(key, fingerprint, peer, grant)) is not None:
            return prior
        if not self.journal.has_room(2):
            self._deny("unavailable", "journal_full", peer=peer, op="send", grant=grant.gid)
        if any(self._pool(pid).available() < n for pid, n in _weighted(charged)):
            self._deny("denied", "budget_exhausted", peer=peer, op="send", grant=grant.gid)
        if validate and (why := validate()):
            self._deny("denied", why, peer=peer, op="send", grant=grant.gid)
        if account_validate and (why := account_validate()):
            self._deny("denied", why, peer=peer, op="send", grant=grant.gid)
        if admit is not None:
            admit()

        chain = self._chain(grant)
        with self._tx():
            self._adjust_pools(charged, reserved=1)
            did = self.journal.record(
                kind, peer=peer, grant=grant.gid, idem=idem,
                chain=[g.gid for g in chain], holders=[g.holder for g in chain],
                bounds=grant.bounds(), **record,
            )
            self.db.execute("INSERT INTO sends VALUES (?, ?, ?, ?, 'intent', ?, ?)",
                            (*key, fingerprint, attempt.target, did, json.dumps(charged)))
            if in_tx is not None:
                in_tx()
        self._point("send.intent", attempt)

        try:
            # The effect carries the decision ID: unique, and the key for reconciliation.
            handoff = prepare(did)
        except Exception as e:
            # Nothing has been handed over: cancel, release, and say why.
            why = "compose_mismatch" if isinstance(e, ComposeMismatch) else "prepare_failed"
            self._resolve_send(did, charged, "cancelled", reason=why)
            self._deny("denied", why, peer=peer, op="send", grant=grant.gid,
                       detail=type(e).__name__)

        # A handoff with a `connect` phase (a connection, TLS, a login) sets up
        # first, without the lock: setup can't perform the effect, and a slow
        # server mustn't hold up everyone else. The final check comes after it.
        connect = getattr(handoff, "connect", None)
        staged = connect is not None and "check_before_connect" not in self.vulns
        if staged:
            try:
                with self._unlocked():
                    connect()
            except Exception as e:
                # Nothing of the effect was sent: a clean failure.
                self._resolve_send(did, charged, "failed", reason="connect_failed",
                                   detail=type(e).__name__)
                return "failed"
            self._point("send.connected", attempt)

        # Final check at the handoff boundary, after preparing (which may have
        # waited on a renderer) and connecting. Nothing has been handed over
        # yet, so a denial here is evidence of no effect.
        def lost() -> str | None:
            why = None
            if "no_commit_recheck" not in self.vulns:
                why = next((w for g in live if (w := self._lost_authority(g))), None)
            if validate and "locker_skip_recheck" not in self.vulns:
                why = why or validate()
            if account_validate and "account_skip_recheck" not in self.vulns:
                why = why or account_validate()
            return why

        if why := lost():
            if connect is not None:
                handoff.abort()
            self._resolve_send(did, charged, "cancelled", reason=why)
            self._deny("denied", why, peer=peer, op="send", grant=grant.gid)

        # A handoff with an `upload` phase (mail) sends all but the end of the
        # message first, without the lock, so a slow server can't hold up a
        # revocation. It isn't a message until its end is sent, under the lock
        # and after a second final check.
        upload = getattr(handoff, "upload", None)
        if upload is not None and staged and "upload_under_lock" not in self.vulns:
            try:
                with self._unlocked():
                    upload()
            except Rejected:  # refused before any of the message was sent
                self._resolve_send(did, charged, "failed")
                return "failed"
            except Exception:  # part of the message went out: never refund on a guess
                self._resolve_send(did, charged, "uncertain")
                return "uncertain"
            upload = None
            self._point("send.uploaded", attempt)
            if "no_upload_recheck" not in self.vulns and (why := lost()):
                # The server must drop an unfinished message, but that's its word,
                # not ours: the effect is stopped, and its budget stays held.
                handoff.abort()
                self._resolve_send(did, charged, "uncertain", reason=why)
                self._deny("denied", why, peer=peer, op="send", grant=grant.gid)

        try:
            if connect is not None and not staged:
                connect()  # the `check_before_connect` control: under the lock, after the check
            if upload is not None:
                upload()  # the `upload_under_lock` control
            # Transmission happens under the lock, coupled to the final check;
            # waiting for the receiver's answer does not.
            answer = None
            waiter = handoff()
            if waiter is not None:
                with self._unlocked():
                    answer = waiter()
        except Rejected:
            status = "failed"
        except LostAck:
            status = "uncertain"
        except Exception:
            # It may have gone out before failing. Never refund on a guess.
            status = "uncertain"
        else:
            status = "accepted"
            if isinstance(answer, dict) and isinstance(answer.get("receipt"), str):
                with self._tx():
                    self.journal.record("mail_answer", protected=True, decision=did,
                                        receipt=answer["receipt"])
        self._point("send.handed", attempt)
        self._resolve_send(did, charged, status)
        return status

    @_locked
    def status(self, decision: str) -> list[dict]:
        """A decision's journal entries, unfiltered: for trusted callers (tests, the harness)."""
        return self.journal.find(decision)

    @_locked
    def decision_for(self, token: str, idem: str) -> str | None:
        """The decision behind a send with this operation ID, in this handle's lineage."""
        grant = self._grant_by_token(token)
        if grant is None:
            return None
        row = self._send_row((self._chain(grant)[0].gid, idem))
        return row["decision"] if row else None

    @_locked
    def version_decision(self, ref: str, version: int) -> str | None:
        try:
            return self.store.get(self.store.resolve(ref), version).attribution.get("decision")
        except UnknownObject:
            return None

    def _by_idem(self, grant: Grant, idem) -> str | None:
        """The decision of a send or write with this operation ID in the grant's lineage."""
        if not isinstance(idem, str):
            return None
        root = self._chain(grant)[0].gid
        row = self._send_row((root, idem))
        if row is not None:
            return row["decision"]
        found = self.db.execute("SELECT decision FROM write_ops WHERE root = ? AND idem = ?",
                                (root, idem)).fetchone()
        return found[0] if found else None

    @_locked
    def status_for(self, peer: str, token: str, decision: str | None = None,
                   idem: str | None = None) -> list[dict]:
        """A decision's record and outcome, for a caller in its lineage (`status.get`).

        The presented handle must be held by the caller, and its grant must be
        the acting grant or one above it (for an approved effect, the
        requester's or one above). A revoked or expired handle still counts,
        so a caller can reconcile after losing its authority. Anything else,
        including an ID that doesn't exist, gets the same answer.
        """
        op = "status.get"
        grant = self._grant_by_token(token)
        if grant is None or grant.holder != peer:
            self._deny("denied", "wrong_peer" if grant else "unknown_handle", peer=peer, op=op)
        if idem is not None:
            decision = self._by_idem(grant, idem)
            if decision is not None and "status_idem_unscoped" in self.vulns:
                return self.journal.find(decision)
        entries = self.journal.find(decision) if isinstance(decision, str) else []
        if "open_status" in self.vulns:
            return entries
        head = entries[0] if entries and entries[0]["id"] == decision else None
        actors = [head.get("grant"), head.get("requester_grant")] if head else []
        if not any(isinstance(gid, str) and grant.gid in [g.gid for g in self._chain(self._grant(gid))]
                   for gid in actors):
            self._deny("denied", "unknown_decision", peer=peer, op=op, grant=grant.gid)
        return entries

    # ---- recovery -------------------------------------------------------

    @_locked
    def recover(self) -> list[dict]:
        """Resolve anything a crash left between intent and outcome.

        A write intent whose version reached the store is recorded as
        published, because the version's attribution names the decision.
        Otherwise it was never published. A send intent becomes uncertain
        and keeps its reservation: a crash isn't evidence the send didn't
        happen. Returns the recovery records made.
        """
        self.store.cleanup_partial()
        made = []
        for entry in self.journal.unsettled_writes():
            if entry.get("created"):  # a new file (D32-C5): in place exactly as intended, or not there
                data = self.mounts.created_content(entry)
                if data is None:
                    self._not_created(entry, recovered=True)
                else:
                    self._created(entry, data, recovered=True)
                made.append({"decision": entry["id"], "status": "not_published" if data is None else "published"})
                continue
            found = [v.number for v in self.store.history(entry["object"])
                     if v.attribution.get("decision") == entry["id"]]
            if not found and self.mounts.recover_write(entry):  # file replaced, store not yet (D32-C3)
                found = [self.store.latest(entry["object"]).number]
            status = "published" if found else "not_published"
            with self._tx():
                self.journal.record("outcome", protected=True, decision=entry["id"],
                                    status=status, recovered=True,
                                    **({"version": found[0]} if found else {}))
            made.append({"decision": entry["id"], "status": status})
        for (did,) in self.db.execute("SELECT decision FROM sends WHERE status = 'intent'").fetchall():
            with self._tx():
                self._set_send_status(did, "uncertain")
                self.journal.record("outcome", protected=True, decision=did,
                                    status="uncertain", recovered=True)
            made.append({"decision": did, "status": "uncertain"})
        return made

    @_locked
    def reconcile(self) -> list[dict]:
        """Ask the receiver about every uncertain send and settle what it can answer.

        Only the receiver's own answer counts: arrived means accepted (the
        allowance is spent), never arrived means failed (the reservation is
        released). No answer leaves the send uncertain.
        """
        made = []
        rows = self.db.execute("SELECT decision, pools FROM sends WHERE status = 'uncertain'").fetchall()
        for did, pools in rows:
            evidence = self._mail_evidence(did)
            if evidence is not None:
                if (status := self._mail_reconcile(did, evidence)) is None:
                    continue
                if self._resolve_send(did, json.loads(pools), status, expect="uncertain",
                                      reconciled=True, evidence="mailbox_copy"):
                    made.append({"decision": did, "status": status})
                continue
            exchange = self._http_exchange(did)
            if exchange is not None:
                if (got := self._http_reconcile(did, exchange)) is None:
                    continue
                if not self._resolve_send(did, json.loads(pools), "accepted", expect="uncertain",
                                          reconciled=True):
                    continue
                made.append({"decision": did, "status": "accepted", "http_status": got["status"]})
                continue
            with self._unlocked():
                arrived = self.receiver.query(did)
            if arrived is None or self._send_status(did) != "uncertain":
                continue
            if not self._resolve_send(did, json.loads(pools), "accepted" if arrived else "failed",
                                      expect="uncertain", reconciled=True):
                continue
            made.append({"decision": did, "status": "accepted" if arrived else "failed"})
        return made

    # ---- internals ------------------------------------------------------

    def _resolve_send(self, did: str, pools: Iterable[str], status: str,
                      expect: str | None = None, **extra) -> bool:
        """Record a send's outcome and settle its reservation accordingly.

        With `expect`, only a send still in that state is settled, checked in
        the same transaction: one reservation is never settled twice.
        """
        pools = list(pools)
        with self._tx():
            if (expect is not None and "settle_twice" not in self.vulns
                    and self._send_status(did) != expect):
                return False
            if status == "accepted":
                self._adjust_pools(pools, reserved=-1, spent=1)
            elif status in ("failed", "cancelled"):
                self._adjust_pools(pools, reserved=-1)
            # "uncertain" keeps the reservation; never refund on a guess.
            self._set_send_status(did, status)
            self.journal.record("outcome", protected=True, decision=did, status=status, **extra)
        return True

    def _clone_pool(self, pid: str, child_gid: str) -> str:
        clone = f"{pid}#copy-{child_gid}"
        self._new_pool(clone, self._pool(pid).limit)
        return clone

    def _chain(self, grant: Grant) -> list[Grant]:
        chain = [grant]
        while chain[-1].parent is not None:
            chain.append(self._grant(chain[-1].parent))
        return chain[::-1]

    def _deny(self, code: str, reason: str, **ctx):
        did = self.journal.record("deny", code=code, reason=reason, **ctx)
        raise Denied(code, reason, did)

    def _grant_for(self, peer: str, token: str, op: str) -> Grant:
        grant = self._grant_by_token(token)
        if grant is None:
            self._deny("denied", "unknown_handle", peer=peer, op=op)
        if grant.holder != peer and "no_peer_binding" not in self.vulns:
            self._deny("denied", "wrong_peer", peer=peer, op=op, grant=grant.gid)
        self._check_live(grant, peer, op)
        if op not in grant.ops:
            self._deny("denied", "op_not_granted", peer=peer, op=op, grant=grant.gid)
        return grant

    def _lost_authority(self, grant: Grant) -> str | None:
        """Why this grant can't act now, or None if it still can."""
        if not self.clock.certain:
            return "clock_uncertain"
        now = self.clock.now()
        for g in self._chain(self._grant(grant.gid)):  # fresh from the database
            if g.revoked:  # ended by a restore's fence, or revoked (D35-C3, step 57)
                restored = g.gid[2:].isdigit() and int(g.gid[2:]) <= self._restored_upto
                return "restored" if restored else "revoked"
            if now >= g.expires_at:
                return "expired"
        return None

    def _check_live(self, grant: Grant, peer: str, op: str) -> None:
        why = self._lost_authority(grant)
        if why == "clock_uncertain":
            self._deny("unavailable", why, peer=peer, op=op, grant=grant.gid)
        if why is not None:
            self._deny("denied", why, peer=peer, op=op, grant=grant.gid)

    def _in_scope(self, grant: Grant, ref: str, peer: str, op: str) -> str:
        # An unknown object and an out-of-scope object get the same answer,
        # so denials don't reveal what exists.
        try:
            oid = self.store.resolve(ref)
        except UnknownObject:
            oid = None
        if oid is None or oid not in grant.objects:
            self._deny("denied", "out_of_scope", peer=peer, op=op, grant=grant.gid)
        if why := self.objects.lost(grant, oid, "write" if op == "write" else "read"):
            self._deny("denied", why, peer=peer, op=op, grant=grant.gid)
        return oid

    def _refresh_mount(self, oid: str, peer: str, op: str, grant: Grant) -> None:
        """A mapped file's outside edit becomes its own version before anyone reads or writes it."""
        if not self.mounts.is_mount(oid):
            return
        try:
            self.mounts.refresh(oid)
        except mount_store.MountError as exc:
            self._deny("unavailable", exc.reason, peer=peer, op=op, grant=grant.gid)

    def _replayed(self, key, fingerprint: str, peer: str, grant: Grant) -> str | None:
        prior = self._send_row(key)
        if prior is None:
            return None
        if prior["fingerprint"] != fingerprint:
            self._deny("denied", "replay_mismatch", peer=peer, op="send", grant=grant.gid)
        # An attempt still in flight has no known outcome yet.
        return "uncertain" if prior["status"] == "intent" else prior["status"]

    def _point(self, point: str, attempt: Attempt) -> None:
        hooks = self._hooks[point]
        if not hooks:
            return
        with self._unlocked():
            for fn in hooks:
                fn(attempt)


class _Staged:
    """A handoff in two phases: `connect` (no effect yet), then calling it transmits.

    Calling returns a waiter for the answer, as a one-phase handoff does.
    """

    def __init__(self, connect, transmit, answered):
        self._open, self._transmit, self._answered = connect, transmit, answered
        self.conn = None

    def connect(self) -> None:
        self.conn = self._open()

    def abort(self) -> None:
        if self.conn is not None:
            self.conn.close()

    def __call__(self):
        conn, self.conn = self.conn, None
        wait = self._transmit(conn)
        return lambda: self._answered(wait())


def _new_token() -> str:
    return "h_" + secrets.token_urlsafe(32)
