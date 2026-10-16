"""Virtual elapsed-time clock (D7).

Deadlines measure elapsed time, including sleep and power-off. When the
clock can't be trusted, work that depends on a deadline pauses instead
of being treated as expired or as still valid.

A listener, if set, is told about every change so the broker can persist
the clock: elapsed time never resets when the broker restarts.
"""

from __future__ import annotations

from typing import Callable


class VirtualClock:
    def __init__(self, now: float = 0.0):
        self._now = now
        self._certain = True
        self.listener: Callable[[], None] | None = None

    def now(self) -> float:
        return self._now

    @property
    def certain(self) -> bool:
        return self._certain

    @certain.setter
    def certain(self, value: bool) -> None:
        self._certain = bool(value)
        self._changed()

    def advance(self, seconds: float) -> None:
        if seconds < 0:
            raise ValueError("elapsed time never runs backwards")
        self._now += seconds
        self._changed()

    def restore(self, now: float, certain: bool) -> None:
        """Load persisted state without notifying the listener."""
        self._now, self._certain = now, certain

    def _changed(self) -> None:
        if self.listener is not None:
            self.listener()
