"""Append-only decision journal with optional finite capacity (T9).

Phase 1 keeps it in memory. Phase 4 moves it to SQLite for crash tests.
"""

from __future__ import annotations

import itertools


class Journal:
    def __init__(self, capacity: int | None = None) -> None:
        self.capacity = capacity
        self.entries: list[dict] = []
        self._ids = itertools.count(1)

    def has_room(self, n: int = 1) -> bool:
        return self.capacity is None or len(self.entries) + n <= self.capacity

    def record(self, kind: str, **fields) -> str | None:
        """Append an entry and return its ID, or None if the journal is full."""
        if not self.has_room():
            return None
        did = f"d-{next(self._ids):04d}"
        self.entries.append({"id": did, "kind": kind, **fields})
        return did

    def find(self, did: str) -> list[dict]:
        """The entry with this ID plus any outcome entries that refer to it."""
        return [e for e in self.entries if e["id"] == did or e.get("decision") == did]
