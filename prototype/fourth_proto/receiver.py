"""Fake external receiver.

`log` is what actually arrived, in order. The observer reads it directly.

The receiver's contract: each dispatch carries a unique ID, and `query`
answers whether that ID ever arrived. That is the reconciliation route
the broker may use after an uncertain outcome (note 40).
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

    def deliver_mail(self, recipients: list[str], raw: bytes, idem: str) -> None:
        """Like a mail relay: one copy to each envelope recipient, nothing else."""
        if self.mode == "reject":
            raise Rejected(",".join(recipients))
        self.log.append({"kind": "mail", "recipients": list(recipients), "raw": raw, "idem": idem})
        if self.mode == "lose_ack":
            raise LostAck(",".join(recipients))

    def query(self, idem: str) -> bool | None:
        """True if this dispatch arrived, False if it never did, None if unknown."""
        return any(m["idem"] == idem for m in self.log)
