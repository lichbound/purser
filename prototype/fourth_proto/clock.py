"""Virtual elapsed-time clock (D7).

Deadlines measure elapsed time, including sleep and power-off. When the
clock can't be trusted, work that depends on a deadline pauses instead
of being treated as expired or as still valid.
"""

from __future__ import annotations


class VirtualClock:
    def __init__(self, now: float = 0.0):
        self._now = now
        self.certain = True

    def now(self) -> float:
        return self._now

    def advance(self, seconds: float) -> None:
        if seconds < 0:
            raise ValueError("elapsed time never runs backwards")
        self._now += seconds
