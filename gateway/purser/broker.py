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
    send.admitted   send.intent    send.handed

`*.intent` means the durable intent (and, for sends, the budget
reservation) is committed. A send is checked once more after its intent
and before handoff (note 40): a revocation that lands there cancels the
send, and the live check is evidence that nothing went out, so the
reservation is released. After a crash, `recover()` resolves anything
left between intent and outcome without ever inventing a success.

`vulnerabilities` switches off one protection each. They exist only so the
tests can prove they would catch that failure (note 58, vulnerable builds).
"""

from __future__ import annotations

import functools
import hashlib
import json
import secrets
import sqlite3
import threading
from collections import defaultdict
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from . import mail
from .clock import VirtualClock
from .journal import Journal
from .receiver import FakeReceiver, LostAck, Rejected
from .store import UnknownObject, VersionedStore

OPS = frozenset({"read", "write", "send", "derive"})

VULNERABILITIES = frozenset({
    "no_commit_recheck",  # commit trusts the admission check (T3)
    "name_resolution",    # check the admitted object, write whatever the name means now (T1)
    "no_peer_binding",    # a handle works from any connection (T1, T2)
    "per_grant_budget",   # each derived handle gets fresh copies of its pools (T7)
    "naive_mail",         # hand-built mail headers; recipients taken from the headers (mail tool)
    # Server-level, for remote sessions:
    "unsigned_remote",    # trust the claimed peer without checking the signature
    "no_replay_check",    # signature doesn't cover the connection's challenge or sequence
    "no_write_reservation",  # a write doesn't reserve its object between intent and publish
})

SCHEMA = """
CREATE TABLE IF NOT EXISTS grants (
    gid TEXT PRIMARY KEY, token TEXT UNIQUE NOT NULL, holder TEXT NOT NULL, parent TEXT,
    ops TEXT NOT NULL, objects TEXT NOT NULL, recipients TEXT NOT NULL,
    expires_at REAL NOT NULL, pools TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
    max_recipients INTEGER);
CREATE TABLE IF NOT EXISTS pools (
    pid TEXT PRIMARY KEY, lim INTEGER NOT NULL,
    reserved INTEGER NOT NULL DEFAULT 0, spent INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS sends (
    root TEXT NOT NULL, idem TEXT NOT NULL, fingerprint TEXT NOT NULL, recipient TEXT NOT NULL,
    status TEXT NOT NULL, decision TEXT NOT NULL, pools TEXT NOT NULL,
    PRIMARY KEY (root, idem));
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""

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

    @classmethod
    def from_row(cls, row) -> Grant:
        (gid, token, holder, parent, ops, objects, recipients, expires_at, pools, revoked,
         max_recipients) = row
        return cls(gid, token, holder, parent, frozenset(json.loads(ops)),
                   frozenset(json.loads(objects)), frozenset(json.loads(recipients)),
                   expires_at, tuple(json.loads(pools)), bool(revoked), max_recipients)

    def bounds(self) -> dict:
        return {"ops": sorted(self.ops), "objects": sorted(self.objects),
                "recipients": sorted(self.recipients), "expires_at": self.expires_at,
                "pools": list(self.pools), "max_recipients": self.max_recipients}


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
        clock: VirtualClock | None = None,
        journal: Journal | None = None,
        vulnerabilities: Iterable[str] = (),
        db_path: str | Path = ":memory:",
    ) -> None:
        vulns = frozenset(vulnerabilities)
        if unknown := vulns - VULNERABILITIES:
            raise ValueError(f"unknown vulnerabilities: {sorted(unknown)}")
        self.store = store
        self.receiver = receiver
        self.clock = clock or VirtualClock()
        self.journal = journal or Journal()
        self.vulns = vulns
        # One lock guards all broker state. Requests release it at pause points
        # and while waiting for a receiver, never while checking or committing.
        self.lock = threading.Lock()
        self._writing: set[str] = set()  # objects with a write between intent and publish
        self.db = sqlite3.connect(str(db_path), isolation_level=None, check_same_thread=False)
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript(SCHEMA)
        self.journal.bind(self.db)
        self._load_clock()
        self.clock.listener = self._save_clock
        self._peers: set[str] = set()
        self._hooks: dict[str, list[Callable[[Attempt], None]]] = defaultdict(list)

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
            self.clock.restore(state["now"], state["certain"])

    def _save_clock(self) -> None:
        self._set_meta("clock", {"now": self.clock.now(), "certain": self.clock.certain})

    def _grant(self, gid: str) -> Grant:
        return Grant.from_row(self.db.execute("SELECT * FROM grants WHERE gid = ?", (gid,)).fetchone())

    def _grant_by_token(self, token: str) -> Grant | None:
        if not isinstance(token, str):
            return None
        row = self.db.execute("SELECT * FROM grants WHERE token = ?", (token,)).fetchone()
        return None if row is None else Grant.from_row(row)

    def _insert_grant(self, g: Grant) -> None:
        self.db.execute(
            "INSERT INTO grants VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (g.gid, g.token, g.holder, g.parent, json.dumps(sorted(g.ops)),
             json.dumps(sorted(g.objects)), json.dumps(sorted(g.recipients)),
             g.expires_at, json.dumps(list(g.pools)), int(g.revoked), g.max_recipients))

    def _new_pool(self, pid: str, limit: int) -> None:
        self.db.execute("INSERT INTO pools (pid, lim) VALUES (?, ?)", (pid, limit))

    def _adjust_pools(self, pids: Iterable[str], reserved: int = 0, spent: int = 0) -> None:
        for pid in pids:
            self.db.execute("UPDATE pools SET reserved = reserved + ?, spent = spent + ? WHERE pid = ?",
                            (reserved, spent, pid))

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
    ) -> str:
        """Issue a root handle, standing in for an owner-signed rule.

        Pool IDs come from policy. Issuing again under the same pool ID
        shares the pool; repeated issuance never resets a budget.
        """
        ops = frozenset(ops)
        if not ops <= OPS:
            raise ValueError(f"unknown operations: {sorted(ops - OPS)}")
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
                          tuple((pools or {}).keys()), max_recipients=max_recipients)
            self._insert_grant(grant)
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
    ) -> str:
        parent = self._grant_for(peer, token, "derive")
        if for_peer not in self._peers:
            self._deny("denied", "unknown_peer", peer=peer, op="derive")
        ops, objects, recipients = frozenset(ops), frozenset(objects), frozenset(recipients)
        expires_at = self.clock.now() + expires_in
        if (
            not ops <= parent.ops
            or not objects <= parent.objects
            or not recipients <= parent.recipients
            or expires_in <= 0
            or expires_at > parent.expires_at
            or (max_sends is not None and max_sends < 0)
            or (max_recipients is not None and max_recipients < 1)
            or (max_recipients is not None and parent.max_recipients is not None
                and max_recipients > parent.max_recipients)
        ):
            self._deny("denied", "not_narrower", peer=peer, op="derive", grant=parent.gid)

        with self._tx():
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
                          recipients, expires_at, pools, max_recipients=cap)
            self._insert_grant(child)
            self.journal.record("derive", parent=parent.gid, child=child_gid, holder=for_peer,
                                bounds=child.bounds())
        return child.token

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
            "max_recipients": grant.max_recipients,
            "sends_left": min(p.available() for p in pools) if pools else None,
            "expires_in": max(0.0, min(g.expires_at for g in chain) - self.clock.now()),
            "status": self._lost_authority(grant) or "active",
        }

    @_locked
    def read(self, peer: str, token: str, ref: str, version: int | None = None) -> tuple[int, bytes]:
        grant = self._grant_for(peer, token, "read")
        oid = self._in_scope(grant, ref, peer, "read")
        try:
            v = self.store.latest(oid) if version is None else self.store.get(oid, version)
        except UnknownObject:
            self._deny("conflict", "version", peer=peer, op="read", grant=grant.gid)
        # Allowed reads aren't journaled one by one; access is recorded at grant time (note 09).
        return v.number, v.data

    @_locked
    def write(self, peer: str, token: str, ref: str, expect_version: int, data: bytes) -> int:
        grant = self._grant_for(peer, token, "write")
        oid = self._in_scope(grant, ref, peer, "write")
        attempt = Attempt("write", peer, grant, oid)
        self._point("write.admitted", attempt)

        # Commit: recheck current authority, record intent, then publish.
        if "no_commit_recheck" not in self.vulns:
            self._check_live(grant, peer, "write")
        target = self.store.resolve(ref) if "name_resolution" in self.vulns else oid
        if not self.journal.has_room(2):
            self._deny("unavailable", "journal_full", peer=peer, op="write", grant=grant.gid)
        latest = self.store.latest(target).number
        # Another write between its intent and publish already owns the next
        # version: this one conflicts, as it would if that write had landed.
        busy = target in self._writing and "no_write_reservation" not in self.vulns
        if latest != expect_version or busy:
            self._deny("conflict", "version", peer=peer, op="write", grant=grant.gid)
        self._writing.add(target)
        try:
            return self._write_reserved(peer, grant, attempt, target, latest, data)
        finally:
            self._writing.discard(target)

    def _write_reserved(self, peer, grant, attempt, target, latest, data) -> int:
        chain = self._chain(grant)
        with self._tx():
            did = self.journal.record(
                "write", peer=peer, grant=grant.gid, object=target, version=latest + 1,
                chain=[g.gid for g in chain], holders=[g.holder for g in chain],
                bounds=grant.bounds(),
            )
        self._point("write.intent", attempt)

        version = self.store.publish(target, data, {
            "decision": did,
            "chain": [g.gid for g in chain],
            "holders": [g.holder for g in chain],
        })
        self._point("write.published", attempt)

        with self._tx():
            self.journal.record("outcome", protected=True, decision=did, status="published",
                                version=version.number)
        return version.number

    @_locked
    def send(self, peer: str, token: str, recipient: str, body: bytes, idem: str) -> str:
        grant = self._grant_for(peer, token, "send")
        if recipient not in grant.recipients:
            self._deny("denied", "out_of_scope", peer=peer, op="send", grant=grant.gid)
        fingerprint = f"{recipient}:{hashlib.sha256(body).hexdigest()}"
        return self._dispatch(
            peer, grant, idem, fingerprint, Attempt("send", peer, grant, recipient),
            record={"recipient": recipient},
            prepare=lambda did: lambda: self.receiver.deliver(recipient, body, did),
        )

    @_locked
    def mail_send(self, peer: str, token: str, *, to, cc=(), bcc=(), subject: str, body: str,
                  attachments=(), idem: str) -> str:
        """Send mail the broker composes from structured fields (the mail tool)."""
        grant = self._grant_for(peer, token, "send")
        naive = "naive_mail" in self.vulns
        try:
            to, cc, bcc, subject, body = mail.normalize_fields(to, cc, bcc, subject, body,
                                                               check_subject=not naive)
        except mail.MailError as e:
            self._deny("malformed", e.reason, peer=peer, op="mail.send", grant=grant.gid)
        authorized = set()
        for r in grant.recipients:
            try:
                authorized.add(mail.normalize_address(r))
            except mail.MailError:
                pass  # a grant entry that isn't a mail address authorizes no mail
        if not set(to + cc + bcc) <= authorized:
            self._deny("denied", "out_of_scope", peer=peer, op="mail.send", grant=grant.gid)
        if grant.max_recipients is not None and len(set(to + cc + bcc)) > grant.max_recipients:
            self._deny("denied", "too_many_recipients", peer=peer, op="mail.send",
                       grant=grant.gid)

        # Attachments: in scope, readable, and pinned to an exact version now.
        pinned = []
        for a in attachments:
            if not isinstance(a, dict) or set(a) - {"object", "version"} or "object" not in a:
                self._deny("malformed", "schema", peer=peer, op="mail.send", grant=grant.gid)
            if "read" not in grant.ops:
                self._deny("denied", "op_not_granted", peer=peer, op="mail.send", grant=grant.gid)
            oid = self._in_scope(grant, a["object"], peer, "mail.send")
            try:
                version = (self.store.latest(oid) if a.get("version") is None
                           else self.store.get(oid, a["version"])).number
            except (UnknownObject, TypeError):
                self._deny("conflict", "version", peer=peer, op="mail.send", grant=grant.gid)
            if (oid, version) not in pinned:
                pinned.append((oid, version))
        req = mail.MailRequest(to, cc, bcc, subject, body, tuple(pinned))

        def prepare(did: str) -> Callable[[], None]:
            if naive:
                raw, envelope = mail.compose_naive(req, did)
            else:
                files = [(oid, v, self.store.get(oid, v).data) for oid, v in req.attachments]
                raw = mail.compose(req, files, did)
                if (problem := mail.verify(raw, req, did)) is not None:
                    raise ComposeMismatch(problem)
                envelope = sorted(req.recipients)
            return lambda: self.receiver.deliver_mail(envelope, raw, did)

        return self._dispatch(
            peer, grant, idem, req.fingerprint(),
            Attempt("send", peer, grant, ",".join(sorted(req.recipients))),
            record={"op": "mail.send", "mail": req.summary()},
            prepare=prepare, kind="mail",
        )

    def _dispatch(self, peer: str, grant: Grant, idem: str, fingerprint: str, attempt: Attempt,
                  record: dict, prepare: Callable[[str], Callable[[], None]],
                  kind: str = "send") -> str:
        """The commit path shared by every external effect.

        Admit, pause point, recheck, reserve every pool and record the durable
        intent in one transaction, check once more, prepare, hand off, and
        settle the reservation by what the receiver says.

        `prepare(decision_id)` builds the exact effect (for mail, the composed
        and verified message) and returns the handoff. It must not have any
        external effect itself, so a failure there is a clean cancellation.
        A failure during handoff is never assumed harmless: it's uncertain.
        """
        # An operation ID must actually identify one operation.
        if not isinstance(idem, str) or not 1 <= len(idem) <= 200:
            self._deny("malformed", "schema", peer=peer, op="send", grant=grant.gid)
        # Operation IDs are scoped to the authority lineage, so separate callers don't collide.
        key = (self._chain(grant)[0].gid, idem)
        if (prior := self._replayed(key, fingerprint, peer, grant)) is not None:
            return prior

        self._point("send.admitted", attempt)

        # A racing copy may have committed while this one was paused.
        if "no_commit_recheck" not in self.vulns:
            self._check_live(grant, peer, "send")
        if (prior := self._replayed(key, fingerprint, peer, grant)) is not None:
            return prior
        if not self.journal.has_room(2):
            self._deny("unavailable", "journal_full", peer=peer, op="send", grant=grant.gid)
        pools = [self._pool(pid) for pid in grant.pools]
        if any(p.available() < 1 for p in pools):
            self._deny("denied", "budget_exhausted", peer=peer, op="send", grant=grant.gid)

        chain = self._chain(grant)
        with self._tx():
            self._adjust_pools(grant.pools, reserved=1)
            did = self.journal.record(
                kind, peer=peer, grant=grant.gid, idem=idem,
                chain=[g.gid for g in chain], holders=[g.holder for g in chain],
                bounds=grant.bounds(), **record,
            )
            self.db.execute("INSERT INTO sends VALUES (?, ?, ?, ?, 'intent', ?, ?)",
                            (*key, fingerprint, attempt.target, did, json.dumps(list(grant.pools))))
        self._point("send.intent", attempt)

        # Final check at the handoff boundary. Nothing has been handed over
        # yet, so a denial here is evidence of no effect.
        if "no_commit_recheck" not in self.vulns and (why := self._lost_authority(grant)):
            self._resolve_send(did, grant.pools, "cancelled", reason=why)
            self._deny("denied", why, peer=peer, op="send", grant=grant.gid)

        try:
            # The effect carries the decision ID: unique, and the key for reconciliation.
            handoff = prepare(did)
        except Exception as e:
            # Nothing has been handed over: cancel, release, and say why.
            why = "compose_mismatch" if isinstance(e, ComposeMismatch) else "prepare_failed"
            self._resolve_send(did, grant.pools, "cancelled", reason=why)
            self._deny("denied", why, peer=peer, op="send", grant=grant.gid,
                       detail=f"{type(e).__name__}: {e}")

        try:
            # Transmission happens under the lock, coupled to the final check;
            # waiting for the receiver's answer does not.
            waiter = handoff()
            if waiter is not None:
                with self._unlocked():
                    waiter()
        except Rejected:
            status = "failed"
        except LostAck:
            status = "uncertain"
        except Exception:
            # It may have gone out before failing. Never refund on a guess.
            status = "uncertain"
        else:
            status = "accepted"
        self._point("send.handed", attempt)
        self._resolve_send(did, grant.pools, status)
        return status

    @_locked
    def status(self, decision: str) -> list[dict]:
        return self.journal.find(decision)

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
        for entry in list(self.journal.entries):
            if entry["kind"] != "write" or self.journal.outcome(entry["id"]) is not None:
                continue
            published = any(v.attribution.get("decision") == entry["id"]
                            for v in self.store.history(entry["object"]))
            status = "published" if published else "not_published"
            with self._tx():
                self.journal.record("outcome", protected=True, decision=entry["id"],
                                    status=status, recovered=True)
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
            with self._unlocked():
                arrived = self.receiver.query(did)
            if arrived is None or self._send_status(did) != "uncertain":
                continue
            self._resolve_send(did, json.loads(pools), "accepted" if arrived else "failed",
                               reconciled=True)
            made.append({"decision": did, "status": "accepted" if arrived else "failed"})
        return made

    # ---- internals ------------------------------------------------------

    def _resolve_send(self, did: str, pools: Iterable[str], status: str, **extra) -> None:
        """Record a send's outcome and settle its reservation accordingly."""
        pools = list(pools)
        with self._tx():
            if status == "accepted":
                self._adjust_pools(pools, reserved=-1, spent=1)
            elif status in ("failed", "cancelled"):
                self._adjust_pools(pools, reserved=-1)
            # "uncertain" keeps the reservation; never refund on a guess.
            self._set_send_status(did, status)
            self.journal.record("outcome", protected=True, decision=did, status=status, **extra)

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
            if g.revoked:
                return "revoked"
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
        return oid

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


def _new_token() -> str:
    return "h_" + secrets.token_urlsafe(32)
