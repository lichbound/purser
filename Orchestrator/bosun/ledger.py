"""One SQLite scheduling ledger and durable command outbox."""

from __future__ import annotations

import os
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import quote

from .client import canonical
from . import migrations

MAX_COMMANDS = 512


class Ledger:
    def __init__(self, path, read_only=False, *, vulnerabilities=()):
        self.path = Path(path)
        self._lock = None
        self.db = None
        if set(vulnerabilities) - migrations.VULNERABILITIES:
            raise ValueError("unknown migration vulnerable control")
        if read_only:
            self.db = sqlite3.connect("file:" + quote(str(self.path.resolve()), safe="/:") + ("?mode=rw" if "read_only_migrates" in vulnerabilities else "?mode=ro"),
                                      uri=True, isolation_level=None)
            self.db.row_factory = sqlite3.Row
            try:
                self.migration = migrations.read_only(self.db, self.path, "ledger", vulnerabilities=vulnerabilities)
            except BaseException:
                self.close()
                raise
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.is_symlink():
            raise ValueError("ledger cannot be a symlink")
        import fcntl
        lock_path = self.path.with_suffix(self.path.suffix + ".lock")
        if lock_path.is_symlink():
            raise ValueError("ledger lock cannot be a symlink")
        self._lock = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(self._lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(self._lock)
            self._lock = None
            raise RuntimeError("another Bosun controller holds this ledger") from None
        try:
            self.db, self.migration = migrations.open_database(self.path, "ledger", vulnerabilities=vulnerabilities)
            self.db.row_factory = sqlite3.Row
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.db is not None:
            self.db.close()
            self.db = None
        if self._lock is not None:
            os.close(self._lock)
            self._lock = None

    @contextmanager
    def transaction(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield self.db
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        else:
            self.db.execute("COMMIT")

    def one(self, sql, args=()):
        row = self.db.execute(sql, args).fetchone()
        return dict(row) if row else None

    def all(self, sql, args=()):
        return [dict(row) for row in self.db.execute(sql, args)]

    def has_table(self, name):
        return self.one("SELECT name FROM sqlite_master WHERE type='table' AND name=?", (name,)) is not None

    def record(self, run, kind, subject, state="", detail=None):
        self.db.execute("INSERT INTO events(run,at,kind,subject,state,detail) VALUES (?,?,?,?,?,?)",
                        (run, time.time(), kind, subject, state, canonical(detail or {})))

    def command(self, cid, run, peer, method, request):
        text = canonical(request)
        with self.transaction() as db:
            old = self.one("SELECT * FROM outbox WHERE id=?", (cid,))
            if old:
                if (old["run"], old["peer"], old["method"], old["request"]) != (run, peer, method, text):
                    raise ValueError("outbox command ID reused with different content")
                return old, False
            count = db.execute("SELECT count(*) FROM outbox WHERE run=?", (run,)).fetchone()[0]
            if count >= MAX_COMMANDS:
                raise ValueError("run command limit reached")
            db.execute("INSERT INTO outbox VALUES (?,?,?,?,?,'pending',NULL,NULL)",
                       (cid, run, peer, method, text))
        return self.one("SELECT * FROM outbox WHERE id=?", (cid,)), True

    def outcome(self, cid, state, reply=None, error=None, *, recovery=None):
        with self.transaction() as db:
            db.execute("UPDATE outbox SET state=?,reply=?,error=? WHERE id=?",
                       (state, canonical(reply) if reply is not None else None, error, cid))
            if recovery:
                run = self.one("SELECT run FROM outbox WHERE id=?", (cid,))["run"]
                self.record(run, "recovery", cid, recovery)

    def summary(self, run):
        row = self.one("SELECT id,state FROM runs WHERE id=?", (run,))
        if row is None:
            raise ValueError("unknown run")
        row["steps"] = self.all("SELECT name,state,generation,effect,approval FROM steps WHERE run=? ORDER BY rowid", (run,))
        row["artifacts"] = self.all("SELECT step,generation,object,version,digest FROM artifacts WHERE run=?", (run,))
        row["commands"] = self.all("SELECT id,method,state,error FROM outbox WHERE run=?", (run,))
        row["pauses"] = self.all("SELECT step,generation,reason,automatic FROM pauses WHERE run=? ORDER BY rowid", (run,)) if self.has_table("pauses") else []
        sender = next((s for s in row["steps"] if s["name"] == "sender"), None)
        if sender and sender["effect"] == "uncertain":
            from .mail_evidence import waiting_for_mail
            config = self.one("SELECT config FROM runs WHERE id=?", (run,))
            import json
            row["mail_waiting"] = waiting_for_mail(json.loads(config["config"]).get("mail_lookup"))
        return row
