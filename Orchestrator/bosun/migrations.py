"""Bosun's append-only, additive SQLite migrations. No gateway dependency.

Released baseline SQL lives in state_baseline.py. Never change a released step;
append a step to the relevant ordered list instead. No executescript: it commits
an active transaction before executing its SQL.
"""

import os
from pathlib import Path
import sqlite3
from urllib.parse import quote

from .state_baseline import LEDGER_SQL, WORKER_SQL, CHANNEL_SQL
from .state_json import NewerState

VULNERABILITIES = frozenset({"ignore_newer_state", "migrate_without_transaction",
                             "migrate_without_copy", "read_only_migrates"})


class MigrationNeeded(ValueError):
    pass


def statements(db, sql):
    pending = ""
    for line in sql.splitlines(keepends=True):
        pending += line
        if sqlite3.complete_statement(pending):
            db.execute(pending)
            pending = ""
    if pending.strip():
        raise ValueError("incomplete migration SQL")


def ledger_baseline(db):
    if db.execute("SELECT 1 FROM sqlite_master WHERE name='meta'").fetchone():
        old = db.execute("SELECT value FROM meta WHERE key='schema'").fetchone()
        if old and old[0] != "1":
            raise NewerState("unsupported legacy ledger schema; use its matching Bosun")
    statements(db, LEDGER_SQL)
    db.execute("INSERT OR IGNORE INTO meta VALUES ('schema','1')")


def worker_baseline(db):
    statements(db, WORKER_SQL)


def channel_baseline(db):
    statements(db, CHANNEL_SQL)


MIGRATIONS = {
    "ledger": [(1, "slice-8 baseline and event triggers", ledger_baseline)],
    "worker": [(1, "slice-8 assignments, commands and audit", worker_baseline)],
    "channel": [(1, "slice-8 remote worker registration", channel_baseline)],
}
REQUIRED = {"ledger": {"runs", "steps", "attempts", "outbox", "artifacts"},
            "worker": {"current", "commands", "audit"}, "channel": {"workers"}}


def version(db):
    return db.execute("PRAGMA user_version").fetchone()[0]


def tables(db):
    return {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def check(db, kind, *, vulnerabilities=(), migrations=None):
    steps = MIGRATIONS[kind] if migrations is None else migrations
    if [s[0] for s in steps] != list(range(1, len(steps) + 1)):
        raise ValueError("migrations must be ordered consecutive versions starting at 1")
    current, latest = version(db), steps[-1][0]
    if current > latest and "ignore_newer_state" not in vulnerabilities:
        raise NewerState(f"{kind}: schema {current} is newer than this Bosun ({latest}); use a newer Bosun")
    return current, steps


def backup(db, path, current):
    """Called with the writer lock held; a separate reader copies committed state."""
    path = Path(path)
    suffix = 0
    while True:
        target = path.with_name(path.name + f".v{current}" + (f"-{suffix}" if suffix else "") + ".bak")
        try:
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            break
        except FileExistsError:
            suffix += 1
    os.close(fd)
    try:
        source = sqlite3.connect("file:" + quote(str(path.resolve()), safe="/:") + "?mode=ro", uri=True)
        copy = sqlite3.connect(target)
        try:
            source.backup(copy)
        finally:
            copy.close()
            source.close()
        with target.open("rb") as stream:
            os.fsync(stream.fileno())
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except BaseException:
        target.unlink(missing_ok=True)
        raise
    return str(target)


def migrate(db, path, kind, *, vulnerabilities=(), migrations=None):
    if set(vulnerabilities) - VULNERABILITIES:
        raise ValueError("unknown migration vulnerable control")
    current, steps = check(db, kind, vulnerabilities=vulnerabilities, migrations=migrations)
    result = {"from": current, "to": current, "applied": [], "backup": None}
    existing = bool(tables(db))
    for number, name, action in steps:
        if number <= current:
            continue
        transactional = "migrate_without_transaction" not in vulnerabilities
        if transactional:
            db.execute("BEGIN IMMEDIATE")
        try:
            # Another opener may have migrated while this connection waited.
            current, _ = check(db, kind, vulnerabilities=vulnerabilities, migrations=steps)
            if number > current:
                if existing and result["backup"] is None and "migrate_without_copy" not in vulnerabilities:
                    result["backup"] = backup(db, path, current)
                action(db)
                db.execute(f"PRAGMA user_version={number}")
                result["applied"].append(name)
            if transactional:
                db.execute("COMMIT")
        except BaseException:
            if transactional:
                db.execute("ROLLBACK")
            raise
    result["to"] = version(db)
    return result


def read_only(db, path, kind, *, vulnerabilities=()):
    if "read_only_migrates" in vulnerabilities:
        return migrate(db, path, kind, vulnerabilities=vulnerabilities)
    current, _ = check(db, kind, vulnerabilities=vulnerabilities)
    if not REQUIRED[kind] <= tables(db):
        raise MigrationNeeded(f"{kind}: migration needed; open with the Bosun writer first")
    if kind == "ledger" and "meta" in tables(db):
        old = db.execute("SELECT value FROM meta WHERE key='schema'").fetchone()
        if old and old[0] != "1":
            raise NewerState("unsupported legacy ledger schema; use its matching Bosun")
    return {"from": current, "to": current, "applied": [], "backup": None}


def open_database(path, kind, *, vulnerabilities=(), **options):
    fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
    os.close(fd)
    db = sqlite3.connect(path, isolation_level=None, **options)
    try:
        db.execute("PRAGMA busy_timeout=5000")
        result = migrate(db, path, kind, vulnerabilities=vulnerabilities)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        return db, result
    except BaseException:
        db.close()
        raise
