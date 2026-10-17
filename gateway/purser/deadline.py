"""A phase deadline for a network exchange.

A timeout per socket operation doesn't bound a phase: a server can answer a
byte at a time, each in time. So at the deadline, a timer shuts the
connection down, and whatever is still waiting on it fails at once.
"""

from __future__ import annotations

import socket
import threading
import time
from typing import Callable


class Deadline:
    def __init__(self, seconds: float, get_sock: Callable[[], socket.socket | None],
                 active: bool = True) -> None:
        self.at = time.monotonic() + seconds
        self.get_sock = get_sock
        self.fired = False
        self._timer = None
        if active:
            self._timer = threading.Timer(seconds, self._fire)
            self._timer.daemon = True
            self._timer.start()

    def _fire(self) -> None:
        self.fired = True
        sock = self.get_sock()
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def left(self) -> float:
        """Seconds until the deadline; a timeout once it has passed."""
        left = self.at - time.monotonic()
        if left <= 0:
            raise socket.timeout("deadline passed")
        return left

    def cancel(self) -> None:
        if self._timer is not None:
            self._timer.cancel()
