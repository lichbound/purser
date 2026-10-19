"""One SQLite scheduling ledger and durable command outbox."""

from __future__ import annotations

import os
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import quote

from .client import canonical

MAX_COMMANDS = 512
SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS runs (
 id TEXT PRIMARY KEY, config TEXT NOT NULL, state TEXT NOT NULL, handle TEXT);
CREATE TABLE IF NOT EXISTS steps (
 run TEXT NOT NULL, name TEXT NOT NULL, state TEXT NOT NULL,
 generation INTEGER NOT NULL DEFAULT 1, effect TEXT NOT NULL DEFAULT 'none',
 approval TEXT, PRIMARY KEY(run, name));
CREATE TABLE IF NOT EXISTS attempts (
 run TEXT NOT NULL, step TEXT NOT NULL, generation INTEGER NOT NULL,
 state TEXT NOT NULL, handles TEXT NOT NULL DEFAULT '{}',
 PRIMARY KEY(run, step, generation));
CREATE TABLE IF NOT EXISTS outbox (
 id TEXT PRIMARY KEY, run TEXT NOT NULL, peer TEXT NOT NULL, method TEXT NOT NULL,
 request TEXT NOT NULL, state TEXT NOT NULL, reply TEXT, error TEXT);
CREATE TABLE IF NOT EXISTS artifacts (
 run TEXT NOT NULL, step TEXT NOT NULL, generation INTEGER NOT NULL,
 object TEXT NOT NULL, version INTEGER NOT NULL, digest TEXT NOT NULL,
 PRIMARY KEY(run, step, generation));
CREATE TABLE IF NOT EXISTS pauses (
 run TEXT NOT NULL, step TEXT NOT NULL, generation INTEGER NOT NULL,
 reason TEXT NOT NULL, automatic INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(run, step, generation));
CREATE TABLE IF NOT EXISTS artifact_evidence (
 run TEXT NOT NULL, step TEXT NOT NULL, generation INTEGER NOT NULL,
 written_by TEXT, PRIMARY KEY(run, step, generation));
CREATE TABLE IF NOT EXISTS events (
 seq INTEGER PRIMARY KEY AUTOINCREMENT, run TEXT NOT NULL, at REAL NOT NULL,
 kind TEXT NOT NULL, subject TEXT NOT NULL, state TEXT NOT NULL, detail TEXT NOT NULL);
"""


def event_triggers():
    """State history commits atomically with scheduling/outbox changes, including crashes."""
    result = []
    details = {
        "runs": ("NEW.id", "NEW.id", "NEW.state", "'{}'", "OLD.state IS NOT NEW.state"),
        "steps": ("NEW.run", "NEW.name", "NEW.state",
                  "json_object('generation',NEW.generation,'effect',NEW.effect,'approval',NEW.approval)",
                  "OLD.state IS NOT NEW.state OR OLD.generation IS NOT NEW.generation OR OLD.effect IS NOT NEW.effect OR OLD.approval IS NOT NEW.approval"),
        "outbox": ("NEW.run", "NEW.id", "NEW.state",
                   "json_object('method',NEW.method,'peer',NEW.peer,'reply',CASE WHEN NEW.method IN ('mail','status','approval_request','approval_status') THEN NEW.reply ELSE NULL END)",
                   "OLD.state IS NOT NEW.state OR OLD.reply IS NOT NEW.reply"),
    }
    for table, (run, subject, state, detail, changed) in details.items():
        for action in ("INSERT", "UPDATE"):
            condition = " WHEN " + changed if action == "UPDATE" else ""
            result.append(f"""CREATE TRIGGER IF NOT EXISTS history_{table}_{action.lower()}
                AFTER {action} ON {table}{condition} BEGIN
                INSERT INTO events(run,at,kind,subject,state,detail)
                VALUES ({run},(julianday('now')-2440587.5)*86400,'{table}',{subject},{state},{detail}); END;""")
    return "\n".join(result)


class Ledger:
    def __init__(self, path, read_only=False):
        self.path = Path(path)
        self._lock = None
        if read_only:
            self.db = sqlite3.connect("file:" + quote(str(self.path.resolve()), safe="/:") + "?mode=ro",
                                      uri=True, isolation_level=None)
            self.db.row_factory = sqlite3.Row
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
        fd = os.open(self.path, os.O_CREAT | os.O_WRONLY, 0o600)
        os.close(fd)
        self.db = sqlite3.connect(self.path, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA busy_timeout=5000")
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript(SCHEMA)
        self.db.executescript(event_triggers())
        version = self.one("SELECT value FROM meta WHERE key='schema'")
        if version and version["value"] != "1":
            self.close()
            raise ValueError("unsupported ledger schema")
        self.db.execute("INSERT OR IGNORE INTO meta VALUES ('schema','1')")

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
