"""Append-only decision journal with finite capacity and a protected reserve.

New effects need room for their intent and outcome *plus* the reserve.
Protected records (revocations, outcomes, recovery decisions) may use
the reserve, so a nearly full journal can still record that authority
shrank or that an attempt's outcome is uncertain (note 40).

Bound to a SQLite connection, entries persist and survive restart. The
in-memory list mirrors the table for reading.
"""

from __future__ import annotations

import itertools
import json
import sqlite3

DEFAULT_RESERVE = 4


class Journal:
    def __init__(self, capacity: int | None = None, reserve: int = DEFAULT_RESERVE) -> None:
        self.capacity = capacity
        self.reserve = reserve
        self.entries: list[dict] = []
        self._ids = itertools.count(1)
        self._db: sqlite3.Connection | None = None

    def bind(self, db: sqlite3.Connection) -> None:
        """Persist to `db`, loading any entries already there."""
        db.execute("CREATE TABLE IF NOT EXISTS journal ("
                   "seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE NOT NULL, body TEXT NOT NULL)")
        self.entries = [json.loads(body) for (body,) in db.execute("SELECT body FROM journal ORDER BY seq")]
        self._ids = itertools.count(len(self.entries) + 1)
        self._db = db

    def has_room(self, n: int = 1) -> bool:
        """Room for `n` new unprotected entries, keeping the reserve free."""
        return self.capacity is None or len(self.entries) + n + self.reserve <= self.capacity

    def allow_more(self, n: int) -> None:
        """Set capacity so exactly `n` more unprotected entries fit."""
        self.capacity = len(self.entries) + self.reserve + n

    def record(self, kind: str, protected: bool = False, **fields) -> str | None:
        """Append an entry and return its ID, or None if there's no room."""
        if self.capacity is not None:
            limit = self.capacity if protected else self.capacity - self.reserve
            if len(self.entries) >= limit:
                return None
        did = f"d-{next(self._ids):04d}"
        entry = {"id": did, "kind": kind, **fields}
        if self._db is not None:
            self._db.execute("INSERT INTO journal (id, body) VALUES (?, ?)",
                             (did, json.dumps(entry, sort_keys=True)))
        self.entries.append(entry)
        return did

    def find(self, did: str) -> list[dict]:
        """The entry with this ID plus any outcome entries that refer to it."""
        return [e for e in self.entries if e["id"] == did or e.get("decision") == did]

    def outcome(self, did: str) -> dict | None:
        for e in reversed(self.entries):
            if e.get("kind") == "outcome" and e.get("decision") == did:
                return e
        return None
