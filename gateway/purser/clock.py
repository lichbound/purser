"""Elapsed time (D7): a virtual clock for tests, and a real one for a running gateway.

Deadlines measure elapsed time, including sleep and power-off. When the
clock can't be trusted, work that depends on a deadline pauses instead
of being treated as expired or as still valid.

Each clock keeps two counts:

- `now()`: elapsed time for **deadlines that end authority** (grants,
  approvals, nonces, pairing). When the sources disagree it takes the
  larger estimate, so authority ends early rather than late.
- `measured()`: elapsed time the machine itself measured, for **waits that
  grant authority** (recovery, D20). Time that was only estimated, such as
  a power-off gap read from the wall clock, never counts toward a wait.

A listener, if set, is told about every change so the broker can persist
the clock: elapsed time never resets when the broker restarts.
"""

from __future__ import annotations

import subprocess
import threading
import time
from pathlib import Path
from typing import Callable

BOOT_ID = Path("/proc/sys/kernel/random/boot_id")


def network_time() -> bool:
    """Whether the system says its wall clock is synchronized with network time (NTP).

    The kernel starts every boot unsynchronized, so a yes is from this boot. Anything but a
    plain yes, or no answer, is a no.
    """
    try:
        out = subprocess.run(["timedatectl", "show", "--property=NTPSynchronized", "--value"],
                             stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return out.returncode == 0 and out.stdout.strip() == "yes"


class VirtualClock:
    """Moves only when told to: the tests' clock."""

    def __init__(self, now: float = 0.0):
        self._now = now
        self._measured = now
        self._certain = True
        self.listener: Callable[[], None] | None = None

    def now(self) -> float:
        return self._now

    def measured(self) -> float:
        return self._measured

    @property
    def certain(self) -> bool:
        return self._certain

    @certain.setter
    def certain(self, value: bool) -> None:
        self._certain = bool(value)
        self._changed()

    def advance(self, seconds: float) -> None:
        """Time passes, and the machine measured it."""
        if seconds < 0:
            raise ValueError("elapsed time never runs backwards")
        self._now += seconds
        self._measured += seconds
        self._changed()

    def estimate(self, seconds: float) -> None:
        """Time passed that the machine didn't measure (say, read off the wall clock)."""
        if seconds < 0:
            raise ValueError("elapsed time never runs backwards")
        self._now += seconds
        self._changed()

    def snapshot(self) -> dict:
        return {"now": self._now, "measured": self._measured, "certain": self._certain}

    def restore(self, state: dict) -> None:
        """Load persisted state without notifying the listener."""
        self._now, self._certain = state["now"], state["certain"]
        self._measured = state.get("measured", state["now"])

    def _changed(self) -> None:
        if self.listener is not None:
            self.listener()


def _boottime() -> float:
    """Seconds since boot, counting suspend (Linux CLOCK_BOOTTIME)."""
    return time.clock_gettime(getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC))


def _boot_id() -> str:
    try:
        return BOOT_ID.read_text().strip()
    except OSError:
        return "unknown"


class ElapsedClock:
    """Real elapsed time for a running gateway.

    Within one boot, the kernel's boot-time counter measures elapsed time,
    sleep included, and survives the gateway restarting. Between readings
    the wall clock is a second witness: if it moved further than the
    counter (a virtual machine paused, say), the difference counts toward
    deadlines but not toward waits. A wall clock moving backwards is ignored.

    Across a reboot the counter starts over, so the gap is known only from
    the wall clock, which anyone with the machine can set. The gap counts
    toward deadlines, never toward waits, and the clock is uncertain until
    it is confirmed (D7), by the operator or by the service once network time
    agrees (`network_time`): deadline-bound work pauses meanwhile.
    """

    def __init__(self, boottime: Callable[[], float] = _boottime,
                 wall: Callable[[], float] = time.time,
                 boot_id: Callable[[], str] = _boot_id, tolerance: float = 5.0):
        self._boottime, self._wall, self._boot_id = boottime, wall, boot_id
        self.tolerance = tolerance
        self._lock = threading.Lock()
        self._now = 0.0
        self._measured = 0.0
        self._certain = True
        self._boot = boot_id()
        self._last_boot, self._last_wall = boottime(), wall()
        self.listener: Callable[[], None] | None = None

    def _tick(self) -> None:
        with self._lock:
            b, w = self._boottime(), self._wall()
            counted, seen = b - self._last_boot, w - self._last_wall
            self._measured += counted
            unmeasured = seen - counted
            self._now += counted + (unmeasured if unmeasured > self.tolerance else 0.0)
            self._last_boot, self._last_wall = b, w

    def now(self) -> float:
        self._tick()
        return self._now

    def measured(self) -> float:
        self._tick()
        return self._measured

    @property
    def certain(self) -> bool:
        return self._certain

    @certain.setter
    def certain(self, value: bool) -> None:
        self._certain = bool(value)
        self._changed()

    def advance(self, seconds: float) -> None:
        raise ValueError("a real clock can't be advanced")

    estimate = advance

    def snapshot(self) -> dict:
        self._tick()
        with self._lock:
            return {"now": self._now, "measured": self._measured, "certain": self._certain,
                    "boot_id": self._boot, "boottime": self._last_boot, "wall": self._last_wall}

    def restore(self, state: dict) -> None:
        """Carry on from a persisted snapshot, counting the time since it was taken."""
        with self._lock:
            b, w = self._boottime(), self._wall()
            self._now, self._certain = state["now"], state["certain"]
            self._measured = state.get("measured", state["now"])
            if state.get("boot_id") == self._boot and "boottime" in state:
                counted = b - state["boottime"]  # the gateway was down; the kernel kept counting
                unmeasured = (w - state["wall"]) - counted
                self._measured += counted
                self._now += counted + (unmeasured if unmeasured > self.tolerance else 0.0)
            else:
                # Rebooted (or a virtual clock's state): only the wall clock knows the gap.
                self._now += max(0.0, w - state.get("wall", w))
                self._certain = False
            self._last_boot, self._last_wall = b, w

    def _changed(self) -> None:
        if self.listener is not None:
            self.listener()
