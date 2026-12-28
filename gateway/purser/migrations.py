"""Versioned migrations for the gateway's state database (step 33).

The database records its schema version in SQLite's `user_version`. On
open, every migration above it runs in order. Each runs in its own
transaction, together with the version bump, so a failure leaves the
database exactly as it was. Before the first migration of an existing
database, a copy is saved beside it (`broker.db.v<N>-<time>.bak`, owner
only), made with SQLite's online backup.

A database from a newer Purser (a version above this code's latest) is
refused: running older code on newer state could misread it, and a
misread grant is a security bug.

Databases made before versioning have version 0. Migration 1 creates the
tables they may lack (all `IF NOT EXISTS`), and migration 2 adds the step
28 columns where step 28's own open didn't already add them.
Migrations only ever add: they never drop a grant, rewrite a status, or
reset a budget, so no migration can revive revoked authority (invariant 8).
"""

from __future__ import annotations

import os
import sqlite3
import time
from pathlib import Path
from typing import Callable

BASELINE = """
CREATE TABLE IF NOT EXISTS grants (
    gid TEXT PRIMARY KEY, token TEXT UNIQUE NOT NULL, holder TEXT NOT NULL, parent TEXT,
    ops TEXT NOT NULL, objects TEXT NOT NULL, recipients TEXT NOT NULL,
    expires_at REAL NOT NULL, pools TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
    max_recipients INTEGER, endpoints TEXT NOT NULL DEFAULT '[]', writes TEXT,
    pins TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS pools (
    pid TEXT PRIMARY KEY, lim INTEGER NOT NULL,
    reserved INTEGER NOT NULL DEFAULT 0, spent INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS sends (
    root TEXT NOT NULL, idem TEXT NOT NULL, fingerprint TEXT NOT NULL, recipient TEXT NOT NULL,
    status TEXT NOT NULL, decision TEXT NOT NULL, pools TEXT NOT NULL,
    PRIMARY KEY (root, idem));
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS approvals (
    aid TEXT PRIMARY KEY, requester TEXT NOT NULL, op TEXT NOT NULL, fingerprint TEXT NOT NULL,
    summary TEXT NOT NULL, preview TEXT NOT NULL, status TEXT NOT NULL, approver TEXT,
    expires_at REAL NOT NULL, decided_by TEXT);
CREATE TABLE IF NOT EXISTS command_ops (
    root TEXT NOT NULL, idem TEXT NOT NULL, op TEXT NOT NULL, fingerprint TEXT NOT NULL,
    result TEXT NOT NULL, PRIMARY KEY (root, idem));
CREATE TABLE IF NOT EXISTS write_ops (
    root TEXT NOT NULL, idem TEXT NOT NULL, fingerprint TEXT NOT NULL, decision TEXT NOT NULL,
    status TEXT NOT NULL, version INTEGER, PRIMARY KEY (root, idem));
CREATE TABLE IF NOT EXISTS persons (peer TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS devices (
    device TEXT PRIMARY KEY, peer TEXT NOT NULL, kind TEXT NOT NULL, key BLOB NOT NULL,
    credential_id TEXT, rp_id TEXT, origin TEXT, session_key BLOB,
    added_at REAL NOT NULL, added_by TEXT NOT NULL, status TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (peer TEXT PRIMARY KEY, key BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS http_credentials (
    origin TEXT PRIMARY KEY, header TEXT NOT NULL, value TEXT NOT NULL,
    idempotent INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS http_exchanges (
    decision TEXT PRIMARY KEY, request TEXT NOT NULL, response TEXT);
CREATE TABLE IF NOT EXISTS mail_evidence (
    decision TEXT PRIMARY KEY, message_id TEXT NOT NULL, raw BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS invites (
    iid TEXT PRIMARY KEY, code_sha256 TEXT UNIQUE NOT NULL, inviter TEXT NOT NULL,
    peer TEXT NOT NULL, bounds TEXT NOT NULL, expires_at REAL NOT NULL, status TEXT NOT NULL,
    redeemed_key TEXT);
CREATE TABLE IF NOT EXISTS recoveries (
    rid TEXT PRIMARY KEY, peer TEXT NOT NULL, started_at REAL NOT NULL, ready_at REAL NOT NULL,
    lapses_at REAL NOT NULL, status TEXT NOT NULL, closed_by TEXT);
CREATE TABLE IF NOT EXISTS person_actions (
    nonce TEXT PRIMARY KEY, peer TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL,
    expires_at REAL NOT NULL, used INTEGER NOT NULL DEFAULT 0);
"""


def _columns(db: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in db.execute(f"PRAGMA table_info({table})")}


def _baseline(db: sqlite3.Connection) -> None:
    """1: every table as of step 27 (D25, D26), for a new database or one made before them."""
    for statement in BASELINE.split(";"):
        if statement.strip():
            db.execute(statement)


def _idempotency_windows(db: sqlite3.Connection) -> None:
    """2: D29's idempotency window and send time (step 28), unless step 28 already added them."""
    if "idem_window" not in _columns(db, "http_credentials"):
        db.execute("ALTER TABLE http_credentials ADD COLUMN idem_window REAL")
    if "sent_at" not in _columns(db, "http_exchanges"):
        db.execute("ALTER TABLE http_exchanges ADD COLUMN sent_at REAL")


def _locker(db, backend=None, vulns=()):
    """3: envelope encryption; overwrite only the explicitly retired secret column."""
    from .locker import Locker, Locked
    db.execute("CREATE TABLE IF NOT EXISTS locker_key(id INTEGER PRIMARY KEY CHECK(id=1), backend TEXT NOT NULL, wrapped BLOB NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS locker_credentials(ref TEXT PRIMARY KEY, version INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0)")
    db.execute("CREATE TABLE IF NOT EXISTS credential_versions(ref TEXT NOT NULL, version INTEGER NOT NULL, cipher BLOB NOT NULL, PRIMARY KEY(ref,version))")
    if "credential_ref" not in _columns(db, "http_exchanges"):
        db.execute("ALTER TABLE http_exchanges ADD COLUMN credential_ref TEXT")
    if "credential_version" not in _columns(db, "http_exchanges"):
        db.execute("ALTER TABLE http_exchanges ADD COLUMN credential_version INTEGER")
    locker = Locker(db, backend, vulns)
    rows = db.execute("SELECT origin, value FROM http_credentials").fetchall()
    if rows and locker.key is None:
        raise Locked()  # Cannot erase a legacy credential until encryption succeeds.
    for origin, value in rows:
        if locker.metadata("http:" + origin) is None:
            locker.rotate("http:" + origin, value)
    # secure_delete is enabled by migrate before opening the transaction.
    db.execute("UPDATE http_credentials SET value=zeroblob(length(CAST(value AS BLOB)))")


def _accounts(db):
    """4: accounts and grant account scope, preserving old credentials as service policy."""
    import json
    from .accounts import legacy_name, legacy_policy, MAX_POOL
    db.execute("CREATE TABLE IF NOT EXISTS accounts(name TEXT PRIMARY KEY, owner TEXT NOT NULL, kind TEXT NOT NULL, config TEXT NOT NULL, credential_ref TEXT NOT NULL, header TEXT, idempotent INTEGER NOT NULL, idem_window REAL, policy TEXT, pool TEXT, legacy INTEGER NOT NULL, actor TEXT NOT NULL, interim INTEGER NOT NULL, auth_schema INTEGER NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS http_credential_uses(decision TEXT NOT NULL, ref TEXT NOT NULL, version INTEGER NOT NULL, PRIMARY KEY(decision,ref,version))")
    # Before per-attempt metadata, any retained version may have authenticated a
    # reconciliation whose answer was lost. Redact that conservative superset.
    db.execute("INSERT OR IGNORE INTO http_credential_uses SELECT e.decision,v.ref,v.version FROM http_exchanges e JOIN credential_versions v ON v.ref=e.credential_ref")
    if "accounts" not in _columns(db, "grants"):
        db.execute("ALTER TABLE grants ADD COLUMN accounts TEXT NOT NULL DEFAULT '[]'")
    for table in ("http_exchanges", "mail_evidence"):
        if "account" not in _columns(db, table):
            db.execute(f"ALTER TABLE {table} ADD COLUMN account TEXT")
    for origin, header, idem, window in db.execute("SELECT origin, header, idempotent, idem_window FROM http_credentials").fetchall():
        name = legacy_name(origin)
        if db.execute("SELECT 1 FROM accounts WHERE name=?", (name,)).fetchone():
            continue
        pool = "account:" + name
        db.execute("INSERT INTO pools(pid,lim) VALUES(?,?)", (pool, MAX_POOL))
        db.execute("INSERT INTO accounts VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (name, "service", "http", json.dumps({"origin": origin}), "http:" + origin, header, idem, window, json.dumps(legacy_policy(origin)), pool, 1, "migration-4", 0, 1))
    # Old decisions/fingerprints stay byte-for-byte intact. New side metadata binds
    # outstanding HTTP exchanges to their original legacy account, never a fallback.
    from urllib.parse import urlsplit
    for did, raw in db.execute("SELECT decision,request FROM http_exchanges WHERE account IS NULL").fetchall():
        request = json.loads(raw)
        url = urlsplit(request["url"])
        origin = url.scheme + "://" + url.netloc
        name = legacy_name(origin)
        if db.execute("SELECT 1 FROM accounts WHERE name=?", (name,)).fetchone():
            db.execute("UPDATE http_exchanges SET account=? WHERE decision=?", (name, did))


def _root_requests(db: sqlite3.Connection) -> None:
    db.execute("CREATE TABLE IF NOT EXISTS root_requests(request TEXT PRIMARY KEY, requester TEXT NOT NULL, idem TEXT NOT NULL, body TEXT NOT NULL, UNIQUE(requester,idem))")


def _account_changes(db: sqlite3.Connection) -> None:
    db.execute("CREATE TABLE IF NOT EXISTS account_changes(request TEXT PRIMARY KEY, owner TEXT NOT NULL, requester TEXT NOT NULL, idem TEXT NOT NULL, body TEXT NOT NULL, cipher BLOB, UNIQUE(requester,idem))")
    db.execute("CREATE TABLE IF NOT EXISTS account_revisions(name TEXT PRIMARY KEY, revision INTEGER NOT NULL)")


def _object_ownership(db: sqlite3.Connection) -> None:
    """7: owners, owner-signed shares, and each signed root's per-object basis (D31)."""
    db.execute("CREATE TABLE IF NOT EXISTS object_owners(object TEXT PRIMARY KEY, owner TEXT NOT NULL, "
               "actor TEXT NOT NULL, at REAL NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS object_shares(share TEXT PRIMARY KEY, object TEXT NOT NULL, "
               "grantor TEXT NOT NULL, person TEXT NOT NULL, level TEXT NOT NULL, reshare INTEGER NOT NULL, "
               "parent TEXT, revoked INTEGER NOT NULL DEFAULT 0, device TEXT, at REAL NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS root_object_basis(root TEXT NOT NULL, object TEXT NOT NULL, "
               "share TEXT, PRIMARY KEY(root, object))")


def _root_envelopes(db: sqlite3.Connection) -> None:
    """8: which signed roots are bound to their person's recipient/endpoint envelope (D31(4))."""
    db.execute("CREATE TABLE IF NOT EXISTS root_envelopes(root TEXT PRIMARY KEY, person TEXT NOT NULL)")


def _journal_index(db: sqlite3.Connection) -> None:
    """9: indexed copies of each journal entry's kind and references (step 43).

    Copies of fields already in each entry's body; nothing is removed or rewritten.
    Entries recorded before this step carry no time, and none is invented for them.
    """
    db.execute("CREATE TABLE IF NOT EXISTS journal ("
               "seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE NOT NULL, body TEXT NOT NULL)")
    have = _columns(db, "journal")
    for name in ("kind", "decision", "grant_ref", "requester_grant"):
        if name not in have:
            db.execute(f"ALTER TABLE journal ADD COLUMN {name} TEXT")
    db.execute("UPDATE journal SET kind = json_extract(body, '$.kind'), "
               "decision = json_extract(body, '$.decision'), grant_ref = json_extract(body, '$.grant'), "
               "requester_grant = json_extract(body, '$.requester_grant')")
    db.execute("CREATE INDEX IF NOT EXISTS journal_decision ON journal(decision)")
    db.execute("CREATE INDEX IF NOT EXISTS journal_kind ON journal(kind)")


def _read_budgets(db: sqlite3.Connection) -> None:
    """10: which read pools each grant draws on (D32-C1, step 43). None for existing grants."""
    db.execute("CREATE TABLE IF NOT EXISTS grant_read_pools(gid TEXT NOT NULL, pool TEXT NOT NULL, "
               "PRIMARY KEY(gid, pool))")


def _typed_operations(db: sqlite3.Connection) -> None:
    """11: typed operations and per-currency spend pools on grants (D32-C2, step 44)."""
    db.execute("CREATE TABLE IF NOT EXISTS grant_operations(gid TEXT NOT NULL, op TEXT NOT NULL, "
               "origin TEXT NOT NULL, limits TEXT NOT NULL, PRIMARY KEY(gid, op, origin))")
    db.execute("CREATE TABLE IF NOT EXISTS grant_spend_pools(gid TEXT NOT NULL, currency TEXT NOT NULL, "
               "pool TEXT NOT NULL, PRIMARY KEY(gid, pool))")


def _mounts(db: sqlite3.Connection) -> None:
    """12: mapped directories and the files imported from them (D32-C3, step 45)."""
    db.execute("CREATE TABLE IF NOT EXISTS mounts(name TEXT PRIMARY KEY, path TEXT NOT NULL, "
               "owner TEXT NOT NULL, at REAL NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS mount_files(object TEXT PRIMARY KEY, mount TEXT NOT NULL, "
               "rel TEXT NOT NULL, sha256 TEXT NOT NULL)")


def _push_subscriptions(db: sqlite3.Connection) -> None:
    """13: one Web Push subscription per device (D33-C2, step 49)."""
    db.execute("CREATE TABLE IF NOT EXISTS push_subscriptions(device TEXT PRIMARY KEY, peer TEXT NOT NULL, "
               "endpoint TEXT NOT NULL, p256dh BLOB NOT NULL, auth BLOB NOT NULL, created_at REAL NOT NULL)")


def _grant_creates(db: sqlite3.Connection) -> None:
    """14: the one mapped folder a grant may add files to, and its count (D32-C5, step 68)."""
    db.execute("CREATE TABLE IF NOT EXISTS grant_creates(gid TEXT PRIMARY KEY, folder TEXT NOT NULL, "
               "pool TEXT NOT NULL)")


# (version, what it does, how). Append only; never edit or reorder a released migration.
MIGRATIONS: list[tuple[int, str, Callable[[sqlite3.Connection], None]]] = [
    (1, "baseline tables (step 27)", _baseline),
    (2, "idempotency windows (D29, step 28)", _idempotency_windows),
    (3, "envelope-encrypted credential versions (D30, step 34)", _locker),
    (4, "account registry and grant account scope (D30, step 35)", _accounts),
    (5, "person-signed root requests (D28, step 36)", _root_requests),
    (6, "owner-signed account changes (D28/D30, step 37)", _account_changes),
    (7, "object owners, shares and signed-root bases (D31, step 41)", _object_ownership),
    (8, "signed roots bound to recipient/endpoint envelopes (D31(4), step 42)", _root_envelopes),
    (9, "indexed journal references (step 43)", _journal_index),
    (10, "per-grant read budgets (D32-C1, step 43)", _read_budgets),
    (11, "typed operations and spend pools (D32-C2, step 44)", _typed_operations),
    (12, "mapped directories (D32-C3, step 45)", _mounts),
    (13, "Web Push subscriptions (D33-C2, step 49)", _push_subscriptions),
    (14, "folders a grant may add files to (D32-C5, step 68)", _grant_creates),
]
LATEST = MIGRATIONS[-1][0]


class NewerSchema(RuntimeError):
    """The state database was written by a newer Purser than this one."""


def version(db: sqlite3.Connection) -> int:
    return db.execute("PRAGMA user_version").fetchone()[0]


def _has_tables(db: sqlite3.Connection) -> bool:
    return db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'grants'").fetchone() is not None


def _backup(db: sqlite3.Connection, path: Path, current: int) -> Path:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    target = path.with_name(f"{path.name}.v{current}-{stamp}.bak")
    n = 1
    while target.exists():
        n += 1
        target = path.with_name(f"{path.name}.v{current}-{stamp}-{n}.bak")
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    copy = sqlite3.connect(target)
    try:
        db.backup(copy)
    finally:
        copy.close()
    return target


def migrate(db: sqlite3.Connection, path: str | Path | None, vulns=(), migrations=None, locker_backend=None) -> dict:
    """Bring the database up to date. Returns what was done; raises NewerSchema."""
    steps = MIGRATIONS if migrations is None else migrations
    latest = steps[-1][0]
    current = version(db)
    if current > latest and "ignore_newer_schema" not in vulns:
        raise NewerSchema(f"this state database is at schema {current}; this Purser knows up to "
                          f"{latest}. Run the newer Purser, or restore a backup made for this one.")
    pending = [m for m in steps if m[0] > current]
    if not pending:
        return {"from": current, "to": current, "applied": [], "backup": None}
    from .locker import lab_backend
    locker_backend = locker_backend or lab_backend(path, vulns)
    db.execute("PRAGMA secure_delete=ON")
    backup = None
    existing = path not in (None, ":memory:") and _has_tables(db)
    if existing and "migrate_without_backup" not in vulns:
        backup = str(_backup(db, Path(path), current))
    applied = []
    for number, what, step in pending:
        if "migrate_without_transaction" in vulns:
            step(db, locker_backend, vulns) if step is _locker else step(db)
            db.execute(f"PRAGMA user_version = {int(number)}")
        else:
            db.execute("BEGIN IMMEDIATE")
            try:
                step(db, locker_backend, vulns) if step is _locker else step(db)
                db.execute(f"PRAGMA user_version = {int(number)}")
            except BaseException:
                db.execute("ROLLBACK")
                raise
            db.execute("COMMIT")
        applied.append({"version": number, "what": what})
    return {"from": current, "to": steps[-1][0], "applied": applied, "backup": backup}
