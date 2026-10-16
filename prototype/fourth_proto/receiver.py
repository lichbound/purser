"""Fake external receiver.

`log` is what actually arrived, in order. The observer reads it directly.
"""

from __future__ import annotations

from typing import Literal

Mode = Literal["accept", "reject", "lose_ack"]


class Rejected(Exception):
    """The receiver definitely refused: trusted evidence that nothing happened."""


class LostAck(Exception):
    """The message arrived, but the acknowledgment never came back."""


class FakeReceiver:
    def __init__(self, mode: Mode = "accept") -> None:
        self.mode: Mode = mode
        self.log: list[dict] = []

    def deliver(self, recipient: str, body: bytes, idem: str) -> None:
        if self.mode == "reject":
            raise Rejected(recipient)
        self.log.append({"recipient": recipient, "body": body, "idem": idem})
        if self.mode == "lose_ack":
            raise LostAck(recipient)
