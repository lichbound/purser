"""The trusted broker: issues handles, checks authority, performs every effect.

Phase 1 runs in one process. Callers are identified by a peer ID that the
connection layer will supply in phase 2; nothing a caller sends can set it.

Evaluation order follows note 18, restricted to what the D2 claim needs:

1. Validate: the handle exists and is held by this peer.
2. Dependencies: the clock is trustworthy, and no grant in the chain is
   revoked or expired.
3. Operation: the handle grants this operation.
4. Scope and limits: the target is in scope, and every budget pool on the
   chain has room.
5. Decision: mutating effects need journal room for intent and outcome.

Writes and sends are admitted, pass a named pause point, and then commit.
The commit rechecks step 2 against current state (note 19). The harness
uses the pause points to force orderings such as admit, revoke, commit.

`vulnerabilities` switches off one protection each. They exist only so the
tests can prove they would catch that failure (note 58, vulnerable builds).
"""

from __future__ import annotations

import hashlib
import itertools
import secrets
from collections import defaultdict
from dataclasses import dataclass
from typing import Callable, Iterable, Mapping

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
})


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
    ) -> None:
        vulns = frozenset(vulnerabilities)
        if unknown := vulns - VULNERABILITIES:
            raise ValueError(f"unknown vulnerabilities: {sorted(unknown)}")
        self.store = store
        self.receiver = receiver
        self.clock = clock or VirtualClock()
        self.journal = journal or Journal()
        self.vulns = vulns
        self._grants: dict[str, Grant] = {}
        self._by_token: dict[str, str] = {}
        self._pools: dict[str, Pool] = {}
        self._peers: set[str] = set()
        self._sends: dict[tuple[str, str], dict] = {}
        self._hooks: dict[str, list[Callable[[Attempt], None]]] = defaultdict(list)
        self._gids = itertools.count(1)

    # ---- trusted setup and harness control -------------------------------

    def register_peer(self, peer: str) -> None:
        self._peers.add(peer)

    def on(self, point: str, fn: Callable[[Attempt], None]) -> None:
        """Run `fn` at a pause point: "write.admitted" or "send.admitted"."""
        self._hooks[point].append(fn)

    def issue_root(
        self,
        holder: str,
        *,
        ops: Iterable[str],
        objects: Iterable[str] = (),
        recipients: Iterable[str] = (),
        expires_in: float,
        pools: Mapping[str, int] | None = None,
    ) -> str:
        """Issue a root handle, standing in for an owner-signed rule.

        Pool IDs come from policy. Issuing again under the same pool ID
        shares the pool; repeated issuance never resets a budget.
        """
        self.register_peer(holder)
        pool_ids = []
        for pid, limit in (pools or {}).items():
            existing = self._pools.get(pid)
            if existing is None:
                self._pools[pid] = Pool(pid, limit)
            elif existing.limit != limit:
                raise ValueError(f"pool {pid} already has limit {existing.limit}")
            pool_ids.append(pid)
        return self._new_grant(
            holder, None, frozenset(ops), frozenset(objects), frozenset(recipients),
            self.clock.now() + expires_in, tuple(pool_ids),
        )

    def revoke_grant(self, token: str) -> None:
        """Trusted revocation, as by the owner or the delegator's workflow."""
        grant = self._grants[self._by_token[token]]
        grant.revoked = True
        self.journal.record("revoke", grant=grant.gid, by="trusted")

    def pool(self, pid: str) -> Pool:
        return self._pools[pid]

    def grant_id(self, token: str) -> str:
        return self._by_token[token]

    # ---- protocol operations --------------------------------------------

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
        ):
            self._deny("denied", "not_narrower", peer=peer, op="derive", grant=parent.gid)

        if "per_grant_budget" in self.vulns:
            pools = tuple(self._clone_pool(pid) for pid in parent.pools)
        else:
            pools = parent.pools
        child_gid = f"g-{next(self._gids)}"
        if max_sends is not None:
            own = f"grant:{child_gid}"
            self._pools[own] = Pool(own, max_sends)
            pools += (own,)

        child = self._new_grant(
            for_peer, parent.gid, ops, objects, recipients, expires_at, pools, gid=child_gid,
        )
        self.journal.record("derive", parent=parent.gid, child=child_gid, holder=for_peer)
        return child

    def revoke(self, peer: str, token: str) -> None:
        """Revoke a handle held by this peer or by one of its delegates.

        The holder of any ancestor may revoke a descendant, so a delegator
        can cut off one worker without ending its own authority. Every
        descendant of the revoked handle fails at its next check.
        """
        gid = self._by_token.get(token)
        if gid is None:
            self._deny("denied", "unknown_handle", peer=peer, op="revoke")
        grant = self._grants[gid]
        if peer not in {g.holder for g in self._chain(grant)}:
            self._deny("denied", "wrong_peer", peer=peer, op="revoke", grant=gid)
        grant.revoked = True
        self.journal.record("revoke", grant=gid, by=peer)

    def read(self, peer: str, token: str, ref: str, version: int | None = None) -> tuple[int, bytes]:
        grant = self._grant_for(peer, token, "read")
        oid = self._in_scope(grant, ref, peer, "read")
        try:
            v = self.store.latest(oid) if version is None else self.store.get(oid, version)
        except UnknownObject:
            self._deny("conflict", "version", peer=peer, op="read", grant=grant.gid)
        # Allowed reads aren't journaled one by one; access is recorded at grant time (note 09).
        return v.number, v.data

    def write(self, peer: str, token: str, ref: str, expect_version: int, data: bytes) -> int:
        grant = self._grant_for(peer, token, "write")
        oid = self._in_scope(grant, ref, peer, "write")
        self._pause(Attempt("write", peer, grant, oid))

        # Commit: recheck current authority, then publish.
        if "no_commit_recheck" not in self.vulns:
            self._check_live(grant, peer, "write")
        target = self.store.resolve(ref) if "name_resolution" in self.vulns else oid
        if not self.journal.has_room(2):
            self._deny("unavailable", "journal_full", peer=peer, op="write", grant=grant.gid)
        if self.store.latest(target).number != expect_version:
            self._deny("conflict", "version", peer=peer, op="write", grant=grant.gid)

        chain = self._chain(grant)
        did = self.journal.record(
            "write", peer=peer, grant=grant.gid, object=target,
            chain=[g.gid for g in chain],
        )
        version = self.store.publish(target, data, {
            "decision": did,
            "chain": [g.gid for g in chain],
            "holders": [g.holder for g in chain],
        })
        self.journal.record("outcome", decision=did, status="published", version=version.number)
        return version.number

    def send(self, peer: str, token: str, recipient: str, body: bytes, idem: str) -> str:
        grant = self._grant_for(peer, token, "send")
        if recipient not in grant.recipients:
            self._deny("denied", "out_of_scope", peer=peer, op="send", grant=grant.gid)
        # Operation IDs are scoped to the authority lineage, so separate callers don't collide.
        key = (self._chain(grant)[0].gid, idem)
        fingerprint = (recipient, hashlib.sha256(body).hexdigest())
        if (prior := self._replayed(key, fingerprint, peer, grant)) is not None:
            return prior

        self._pause(Attempt("send", peer, grant, recipient))

        # Commit: recheck, re-test the operation ID (a racing copy may have
        # committed while this one was paused), reserve every pool atomically,
        # record intent, then hand off.
        if "no_commit_recheck" not in self.vulns:
            self._check_live(grant, peer, "send")
        if (prior := self._replayed(key, fingerprint, peer, grant)) is not None:
            return prior
        if not self.journal.has_room(2):
            self._deny("unavailable", "journal_full", peer=peer, op="send", grant=grant.gid)
        pools = [self._pools[pid] for pid in grant.pools]
        if any(p.available() < 1 for p in pools):
            self._deny("denied", "budget_exhausted", peer=peer, op="send", grant=grant.gid)
        for p in pools:
            p.reserved += 1

        did = self.journal.record(
            "send", peer=peer, grant=grant.gid, recipient=recipient, idem=idem,
            chain=[g.gid for g in self._chain(grant)], pools=list(grant.pools),
        )
        record = {"fingerprint": fingerprint, "status": "pending", "decision": did}
        self._sends[key] = record
        try:
            self.receiver.deliver(recipient, body, idem)
        except Rejected:
            # Definite refusal is evidence of no effect, so the reservation is released.
            for p in pools:
                p.reserved -= 1
            status = "failed"
        except LostAck:
            # It may have arrived. Keep the reservation; never refund on a guess.
            status = "uncertain"
        else:
            for p in pools:
                p.reserved -= 1
                p.spent += 1
            status = "accepted"
        record["status"] = status
        self.journal.record("outcome", decision=did, status=status)
        return status

    def status(self, decision: str) -> list[dict]:
        return self.journal.find(decision)

    # ---- internals ------------------------------------------------------

    def _new_grant(self, holder, parent, ops, objects, recipients, expires_at, pools, gid=None) -> str:
        if not ops <= OPS:
            raise ValueError(f"unknown operations: {sorted(ops - OPS)}")
        gid = gid or f"g-{next(self._gids)}"
        token = "h_" + secrets.token_urlsafe(32)
        self._grants[gid] = Grant(gid, token, holder, parent, ops, objects, recipients, expires_at, pools)
        self._by_token[token] = gid
        return token

    def _clone_pool(self, pid: str) -> str:
        original = self._pools[pid]
        clone = f"{pid}#copy{next(self._gids)}"
        self._pools[clone] = Pool(clone, original.limit)
        return clone

    def _chain(self, grant: Grant) -> list[Grant]:
        chain = [grant]
        while chain[-1].parent is not None:
            chain.append(self._grants[chain[-1].parent])
        return chain[::-1]

    def _deny(self, code: str, reason: str, **ctx):
        did = self.journal.record("deny", code=code, reason=reason, **ctx)
        raise Denied(code, reason, did)

    def _grant_for(self, peer: str, token: str, op: str) -> Grant:
        gid = self._by_token.get(token)
        if gid is None:
            self._deny("denied", "unknown_handle", peer=peer, op=op)
        grant = self._grants[gid]
        if grant.holder != peer and "no_peer_binding" not in self.vulns:
            self._deny("denied", "wrong_peer", peer=peer, op=op, grant=gid)
        self._check_live(grant, peer, op)
        if op not in grant.ops:
            self._deny("denied", "op_not_granted", peer=peer, op=op, grant=gid)
        return grant

    def _check_live(self, grant: Grant, peer: str, op: str | None) -> None:
        if not self.clock.certain:
            self._deny("unavailable", "clock_uncertain", peer=peer, op=op, grant=grant.gid)
        now = self.clock.now()
        for g in self._chain(grant):
            if g.revoked:
                self._deny("denied", "revoked", peer=peer, op=op, grant=grant.gid, at=g.gid)
            if now >= g.expires_at:
                self._deny("denied", "expired", peer=peer, op=op, grant=grant.gid, at=g.gid)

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

    def _replayed(self, key, fingerprint, peer: str, grant: Grant) -> str | None:
        prior = self._sends.get(key)
        if prior is None:
            return None
        if prior["fingerprint"] != fingerprint:
            self._deny("denied", "replay_mismatch", peer=peer, op="send", grant=grant.gid)
        return prior["status"]

    def _pause(self, attempt: Attempt) -> None:
        for fn in self._hooks[f"{attempt.op}.admitted"]:
            fn(attempt)
