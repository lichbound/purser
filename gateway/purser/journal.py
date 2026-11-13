"""Append-only decision journal with finite capacity and a protected reserve.

New effects need room for their intent and outcome *plus* the reserve.
Protected records (revocations, outcomes, recovery decisions) may use
the reserve, so a nearly full journal can still record that authority
shrank or that an attempt's outcome is uncertain (note 40).

Bound to a SQLite connection, entries live only in the table: lookups use
its indexes (migration 9), and nothing is mirrored in memory, so a standing
service doesn't grow or slow down as the journal does. Size and numbering
come from the table itself, so a rolled-back transaction can't leave them
out of step. Unbound (some tests), entries are a plain list.

Each new entry carries `at` (D32-C1): the gateway's elapsed-time reading and
whether the clock was certain, which is the time authority decisions use, and
wall-clock UTC labelled as the host's observation, for people to read.
"""

from __future__ import annotations

import datetime
import json
import sqlite3

DEFAULT_RESERVE = 4
COLUMNS = ("kind", "decision", "grant_ref", "requester_grant")  # indexed copies of body fields


def columns_of(entry: dict) -> tuple:
    return (entry.get("kind"), entry.get("decision"), entry.get("grant"), entry.get("requester_grant"))


class Journal:
    def __init__(self, capacity: int | None = None, reserve: int = DEFAULT_RESERVE) -> None:
        self.capacity = capacity
        self.reserve = reserve
        self._mem: list[dict] = []
        self._db: sqlite3.Connection | None = None
        self.clock = None  # set by the broker; entries recorded without one carry no time

    def bind(self, db: sqlite3.Connection) -> None:
        """Persist to `db`. Entries already there stay there; none are loaded."""
        db.execute("CREATE TABLE IF NOT EXISTS journal ("
                   "seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE NOT NULL, body TEXT NOT NULL)")
        self._db = db

    # ---- size and room ----------------------------------------------------------------

    def __bool__(self) -> bool:
        return True  # an empty journal is still a journal (`journal or Journal()`)

    def __len__(self) -> int:
        if self._db is None:
            return len(self._mem)
        # No entry is ever deleted, and a rolled-back insert frees its seq.
        return self._db.execute("SELECT COALESCE(MAX(seq), 0) FROM journal").fetchone()[0]

    def has_room(self, n: int = 1) -> bool:
        """Room for `n` new unprotected entries, keeping the reserve free."""
        return self.capacity is None or len(self) + n + self.reserve <= self.capacity

    def allow_more(self, n: int) -> None:
        """Set capacity so exactly `n` more unprotected entries fit."""
        self.capacity = len(self) + self.reserve + n

    # ---- writing ------------------------------------------------------------------------

    def _at(self) -> dict | None:
        if self.clock is None:
            return None
        utc = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")
        return {"elapsed": self.clock.now(), "certain": bool(self.clock.certain),
                "utc": utc, "utc_source": "host"}

    def record(self, kind: str, protected: bool = False, **fields) -> str | None:
        """Append an entry and return its ID, or None if there's no room."""
        size = len(self)
        if self.capacity is not None:
            limit = self.capacity if protected else self.capacity - self.reserve
            if size >= limit:
                return None
        did = f"d-{size + 1:04d}"
        entry = {"id": did, "kind": kind, **fields}
        if (at := self._at()) is not None and "at" not in fields:
            entry["at"] = at
        if self._db is not None:
            self._db.execute("INSERT INTO journal (id, body, kind, decision, grant_ref, requester_grant) "
                             "VALUES (?, ?, ?, ?, ?, ?)",
                             (did, json.dumps(entry, sort_keys=True), *columns_of(entry)))
        else:
            self._mem.append(entry)
        return did

    # ---- reading ------------------------------------------------------------------------

    def _rows(self, where: str = "", args=(), order: str = "seq") -> list[dict]:
        sql = f"SELECT body FROM journal {where} ORDER BY {order}"
        return [json.loads(body) for (body,) in self._db.execute(sql, args)]

    @property
    def entries(self) -> list[dict]:
        """Every entry, in order. For views and tests; the broker's own paths use the indexes."""
        return list(self._mem) if self._db is None else self._rows()

    def find(self, did: str) -> list[dict]:
        """The entry with this ID plus any entries that refer to it."""
        if self._db is None:
            return [e for e in self._mem if e["id"] == did or e.get("decision") == did]
        return self._rows("WHERE id = ? OR decision = ?", (did, did))

    def outcome(self, did: str) -> dict | None:
        if self._db is None:
            return next((e for e in reversed(self._mem)
                         if e.get("kind") == "outcome" and e.get("decision") == did), None)
        rows = self._rows("WHERE kind = 'outcome' AND decision = ?", (did,), "seq DESC LIMIT 1")
        return rows[0] if rows else None

    def of_kinds(self, kinds) -> list[dict]:
        """Entries of these kinds, in order."""
        kinds = tuple(kinds)
        if self._db is None:
            return [e for e in self._mem if e.get("kind") in kinds]
        marks = ",".join("?" * len(kinds))
        return self._rows(f"WHERE kind IN ({marks})", kinds)

    def unsettled_writes(self) -> list[dict]:
        """Write intents with no outcome recorded."""
        if self._db is None:
            done = {e.get("decision") for e in self._mem if e.get("kind") == "outcome"}
            return [e for e in self._mem if e.get("kind") == "write" and e["id"] not in done]
        return self._rows("WHERE kind = 'write' AND NOT EXISTS (SELECT 1 FROM journal o "
                          "WHERE o.kind = 'outcome' AND o.decision = journal.id)")
