"""Snapshots of a service's state, and restoring one behind a fence (D35(5), D35-C3, step 57).

A snapshot is taken by the running service, holding the broker's lock, so the
database and the document store agree:

    DIR/manifest.json      format, schema, release, host UTC, elapsed time, Locker kind,
                           the state path, and every file's SHA-256
    DIR/broker.db          SQLite's online backup (the Locker's wrapped key is inside)
    DIR/store/...          document versions
    DIR/service.json, DIR/tls/cert.pem, DIR/tls/key.pem
    DIR/locker.kek         the lab `file` Locker's key; never for `tpm`

A `tpm` snapshot restores only on the same machine, to the same state path: the
Windows TPM key is named from that path and can't leave the machine (D35-C3(2)).

A restore runs with the service stopped. It checks every file, moves the current
state aside (never deleting it) and puts the snapshot in its place, then fences it
in one transaction (D35-C3(4)-(5)):

- every grant from before is ended (reported as `restored`), and so is everything
  that was waiting: approvals, invitations, root requests, account changes,
  person actions, recoveries and pending devices;
- every revocation made since the snapshot is carried forward from the state it
  replaces: devices, agent sessions, shares and credentials. Without that state
  (`previous_lost`), the portal asks each person to check their devices.

People, devices and agent sessions stay: they carry no authority by themselves.
Uncertain effects keep their budgets. The clock carries on under D7.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import shutil
import sqlite3
import time
from pathlib import Path, PurePosixPath

from . import migrations

FORMAT = 1
MANIFEST = "manifest.json"
REQUIRED = ("broker.db", "tls/cert.pem", "tls/key.pem")

# Vulnerable controls, for tests only: each removes one protection.
VULNERABILITIES = frozenset({
    "snapshot_unlocked",  # the snapshot copies without the broker's lock: database and store can disagree
    "restore_unchecked_manifest",  # a restore takes the files without checking their hashes
    "restore_keeps_roots",  # grants from before the restore stay live
    "restore_no_epoch",  # approvals, invitations, requests and recoveries from before stay usable
    "restore_forgets_revocations",  # revocations made since the snapshot come back undone
})


class SnapshotError(ValueError):
    def __init__(self, reason: str, detail: str = ""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _utc() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def _fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _copy(src: Path, dst: Path) -> None:
    """One regular file, owner-only, synced. Links are refused."""
    if src.is_symlink() or not src.is_file():
        raise SnapshotError("not_a_file", str(src))
    dst.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as out, open(src, "rb") as f:
        shutil.copyfileobj(f, out)
        out.flush()
        os.fsync(out.fileno())


def _store_files(store: Path) -> list[Path]:
    """The document store's files, without leftovers of an interrupted write."""
    if not store.is_dir():
        return []
    return sorted(p for p in store.rglob("*") if p.is_file() and not p.name.endswith(".tmp"))


# ---- taking a snapshot (inside the running service) ---------------------------------------

def take(state: Path, db: sqlite3.Connection, lock, dest: Path, *, clock, locker: str,
         vulns=(), between=None) -> dict:
    """Write a snapshot of `state` to the new directory `dest`. `between` is a test hook,
    called after the database is copied and before the store is."""
    state, dest = Path(state).resolve(), Path(dest).absolute()
    if dest.exists() or dest.is_symlink():
        raise SnapshotError("exists", str(dest))
    if not dest.parent.is_dir() and not dest.parent.parent.is_dir():
        raise SnapshotError("no_parent", str(dest.parent))
    if dest.resolve() == state or state in dest.resolve().parents:
        raise SnapshotError("inside_state", "a snapshot can't be written inside the state it copies")
    dest.parent.mkdir(mode=0o700, exist_ok=True)  # ~/.purser/snapshots, on a new install
    dest.mkdir(mode=0o700)
    try:
        held = "snapshot_unlocked" not in vulns
        if held:
            lock.acquire()
        try:
            copy = sqlite3.connect(dest / "broker.db")
            try:
                db.backup(copy)
                schema = migrations.version(copy)
            finally:
                copy.close()
            os.chmod(dest / "broker.db", 0o600)
            elapsed = clock.now()
            if between is not None:
                between()
            for f in _store_files(state / "store"):
                _copy(f, dest / "store" / f.relative_to(state / "store"))
        finally:
            if held:
                lock.release()
        for name in ("service.json", "tls/cert.pem", "tls/key.pem"):
            if (state / name).exists():
                _copy(state / name, dest / name)
        if locker == "file":
            _copy(state / "locker.kek", dest / "locker.kek")
        files = {p.relative_to(dest).as_posix(): _sha256(p)
                 for p in sorted(dest.rglob("*")) if p.is_file()}
        manifest = {"format": FORMAT, "kind": "purser-snapshot", "schema": schema,
                    "created_utc": _utc(), "elapsed": elapsed, "locker": locker,
                    "state": str(state), "files": files}
        fd = os.open(dest / MANIFEST, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as out:
            json.dump(manifest, out, indent=1, sort_keys=True)
            out.flush()
            os.fsync(out.fileno())
        _fsync_dir(dest)
    except BaseException:
        shutil.rmtree(dest, ignore_errors=True)
        raise
    return {"snapshot": str(dest), "schema": schema, "files": len(files), "locker": locker,
            "manifest_sha256": _sha256(dest / MANIFEST), "created_utc": manifest["created_utc"]}


# ---- checking one -----------------------------------------------------------------------

def verify(src: Path, vulns=()) -> dict:
    """The snapshot's manifest, once every file it names is there, regular and unchanged,
    nothing else is, and its schema is one this Purser knows."""
    src = Path(src).absolute()
    try:
        manifest = json.loads((src / MANIFEST).read_text())
    except (OSError, ValueError):
        raise SnapshotError("no_manifest", str(src)) from None
    if (not isinstance(manifest, dict) or manifest.get("kind") != "purser-snapshot"
            or manifest.get("format") != FORMAT or not isinstance(manifest.get("files"), dict)
            or manifest.get("locker") not in ("file", "tpm", "linux-tpm")
            or not isinstance(manifest.get("state"), str)
            or type(manifest.get("schema")) is not int):
        raise SnapshotError("bad_manifest")
    files = manifest["files"]
    for name in files:
        rel = PurePosixPath(name)
        if (not isinstance(name, str) or rel.is_absolute() or ".." in rel.parts or name == MANIFEST
                or str(rel) != name):
            raise SnapshotError("bad_manifest", f"unsafe path {name!r}")
    for name in REQUIRED + (("locker.kek",) if manifest["locker"] == "file" else ()):
        if name not in files:
            raise SnapshotError("bad_manifest", f"missing {name}")
    if manifest["locker"] != "file" and "locker.kek" in files:
        raise SnapshotError("bad_manifest", "a TPM snapshot holds no key file")
    if "restore_unchecked_manifest" not in vulns:
        present = {p.relative_to(src).as_posix() for p in src.rglob("*")
                   if (p.is_file() or p.is_symlink()) and p.name != MANIFEST}
        if present != set(files):
            raise SnapshotError("changed", "files differ from the manifest")
        for name, digest in files.items():
            path = src / name
            if path.is_symlink() or not path.is_file() or _sha256(path) != digest:
                raise SnapshotError("changed", name)
    if manifest["schema"] > migrations.LATEST:
        raise SnapshotError("newer_schema", f"schema {manifest['schema']}; this Purser knows up to "
                                            f"{migrations.LATEST}")
    return manifest


# ---- restoring one (the service stopped) -------------------------------------------------

def _lock(state: Path):
    import fcntl
    fd = os.open(state / "service.lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise SnapshotError("service_running", f"stop the service on {state} first") from None
    return fd


def _readable(db_path: Path) -> bool:
    if not db_path.is_file():
        return False
    try:
        db = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        try:
            ok = db.execute("PRAGMA quick_check").fetchone()[0] == "ok"
            db.execute("SELECT COUNT(*) FROM grants").fetchone()
            return ok
        finally:
            db.close()
    except sqlite3.Error:
        return False


def restore(state: Path, src: Path, *, previous_lost: bool = False, vulns=()) -> dict:
    """Put the snapshot at `src` in place of the stopped service's `state`, behind the fence."""
    state, src = Path(state).absolute(), Path(src).absolute()
    manifest = verify(src, vulns)
    if manifest["locker"] == "tpm" and Path(manifest["state"]) != state.resolve():
        raise SnapshotError("other_state", f"a tpm snapshot restores only to {manifest['state']}")
    lock = None
    aside = None
    previous = None
    if state.exists():
        lock = _lock(state)
        readable = _readable(state / "broker.db")
        if readable and previous_lost:
            os.close(lock)
            raise SnapshotError("previous_readable", "the current state is readable: its revocations "
                                                     "carry forward; restore without --previous-lost")
        if not readable and not previous_lost:
            os.close(lock)
            raise SnapshotError("previous_unreadable", "the current state's database can't be read; "
                                                       "pass --previous-lost to restore without it")
        aside = state.with_name(f"{state.name}.before-restore-{time.strftime('%Y%m%d-%H%M%S')}")
        n = 1
        while aside.exists():
            n += 1
            aside = state.with_name(f"{state.name}.before-restore-{time.strftime('%Y%m%d-%H%M%S')}-{n}")
        os.rename(state, aside)
        os.close(lock)
        previous = aside / "broker.db" if readable else None
    elif not previous_lost:
        raise SnapshotError("previous_unreadable", f"there is no state at {state}; "
                                                   "pass --previous-lost to restore without it")
    state.mkdir(mode=0o700, parents=True)
    lock = _lock(state)  # no service starts on it until the fence is in place
    try:
        for name in manifest["files"]:
            _copy(src / name, state / name)
        os.chmod(state, 0o700)
        if (state / "tls").is_dir():
            os.chmod(state / "tls", 0o700)
        result = fence(state / "broker.db", previous, manifest, {
            "snapshot": str(src), "manifest_sha256": _sha256(src / MANIFEST),
            "aside": str(aside) if aside else None}, vulns)
        _fsync_dir(state)
    finally:
        os.close(lock)
    return {"restored": str(state), "from": str(src), "aside": str(aside) if aside else None,
            "snapshot_utc": manifest["created_utc"], "previous_lost": previous is None, **result}


def _has(db, table: str) -> bool:
    return db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone() is not None


def _gid_number(db) -> int:
    row = db.execute("SELECT value FROM meta WHERE key='gid_seq'").fetchone()
    return int(json.loads(row[0])) if row else 0


def fence(db_path: Path, previous: Path | None, manifest: dict, where: dict, vulns=()) -> dict:
    """In one transaction on the restored database: end what came before, carry revocations
    forward from `previous` (the database it replaces) and record the restore."""
    from .journal import Journal
    db = sqlite3.connect(db_path, isolation_level=None)
    try:
        prev = sqlite3.connect(f"file:{previous}?mode=ro", uri=True) if previous else None
        counts: dict[str, int] = {}

        def run(name, sql, args=()):
            counts[name] = counts.get(name, 0) + db.execute(sql, args).rowcount

        db.execute("BEGIN IMMEDIATE")
        try:
            if "restore_keeps_roots" not in vulns:
                run("grants", "UPDATE grants SET revoked=1 WHERE revoked=0")
            if "restore_no_epoch" not in vulns:
                run("approvals", "UPDATE approvals SET status='voided' WHERE status IN ('pending','approved')")
                run("invitations", "UPDATE invites SET status='cancelled' WHERE status='pending'")
                run("person_actions", "UPDATE person_actions SET used=1 WHERE used=0")
                run("recoveries", "UPDATE recoveries SET status='cancelled', closed_by='restore' "
                                  "WHERE status='waiting'")
                run("pending_devices", "UPDATE devices SET status='discarded' WHERE status='pending'")
                for table in ("root_requests", "account_changes"):
                    if not _has(db, table):
                        continue
                    for rid, body in db.execute(f"SELECT request, body FROM {table}").fetchall():
                        value = json.loads(body)
                        if value.get("status") == "pending":
                            value["status"] = "expired"
                            db.execute(f"UPDATE {table} SET body=? WHERE request=?",
                                       (json.dumps(value, sort_keys=True, separators=(",", ":")), rid))
                            counts[table] = counts.get(table, 0) + 1
            if prev is not None and "restore_forgets_revocations" not in vulns:
                _carry_forward(db, prev, counts)
            record = {"epoch": _epoch(db) + 1, "upto_gid": _gid_number(db),
                      "snapshot_utc": manifest["created_utc"], "restored_utc": _utc(),
                      "previous_lost": prev is None, **where}
            db.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('restore', ?)", (json.dumps(record),))
            journal = Journal()
            journal.bind(db)
            journal.record("restored", protected=True, **record, ended=counts)
            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise
        finally:
            if prev is not None:
                prev.close()
    finally:
        db.close()
    return {"epoch": record["epoch"], "ended": counts}


def _epoch(db) -> int:
    row = db.execute("SELECT value FROM meta WHERE key='restore'").fetchone()
    return json.loads(row[0])["epoch"] if row else 0


def _carry_forward(db, prev, counts) -> None:
    """Every revocation the replaced state made since the snapshot, applied to the restored one."""
    def bump(name, n):
        counts[name] = counts.get(name, 0) + n

    for device, status in prev.execute("SELECT device, status FROM devices WHERE status IN "
                                       "('revoked','retired','discarded')").fetchall():
        bump("devices", db.execute("UPDATE devices SET status=? WHERE device=? AND status!=?",
                                   (status, device, status)).rowcount)
    later = dict(prev.execute("SELECT peer, key FROM sessions").fetchall())
    for peer, key in db.execute("SELECT peer, key FROM sessions").fetchall():
        if peer not in later:  # revoked since
            bump("sessions", db.execute("DELETE FROM sessions WHERE peer=?", (peer,)).rowcount)
        elif later[peer] != key:  # its key replaced since: the old one no longer speaks
            bump("sessions", db.execute("UPDATE sessions SET key=? WHERE peer=?", (later[peer], peer)).rowcount)
    for table, key in (("object_shares", "share"), ("locker_credentials", "ref")):
        if _has(db, table) and _has(prev, table):
            for (ident,) in prev.execute(f"SELECT {key} FROM {table} WHERE revoked=1").fetchall():
                bump(table, db.execute(f"UPDATE {table} SET revoked=1 WHERE {key}=? AND revoked=0",
                                       (ident,)).rowcount)
    if _has(db, "push_subscriptions") and _has(prev, "push_subscriptions"):
        kept = {d for (d,) in prev.execute("SELECT device FROM push_subscriptions")}
        for (device,) in db.execute("SELECT device FROM push_subscriptions").fetchall():
            if device not in kept:  # switched off since
                bump("push_subscriptions",
                     db.execute("DELETE FROM push_subscriptions WHERE device=?", (device,)).rowcount)
