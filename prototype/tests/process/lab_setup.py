"""Phase 2 constants and helpers.

These tests use only the lab, the observer, and the wire protocol. They
must not import fourth_proto.broker or anything behind it.
"""

from __future__ import annotations

from dataclasses import dataclass

from harness.lab import Lab, Puppet, b64
from harness.observer import Observer

INVOICE = "obj-invoice"
TAXES = "obj-taxes"
ACCOUNTANT = "accountant"
SEND_POOL = "policy:accountant-send"
PEERS = ("client", "service", "worker", "worker2", "intruder")


def ok(reply: dict) -> dict:
    assert reply.get("ok"), reply
    return reply["result"]


def reason(reply: dict) -> str:
    assert not reply.get("ok"), reply
    return reply["error"]["reason"]


@dataclass
class Setup:
    lab: Lab
    obs: Observer
    client: str   # root handle: invoice only, one send to the accountant
    service: str  # the service's own handle: invoice and taxes
    p: dict[str, Puppet]

    def derive(self, holder: str, token: str, for_peer: str, **kw) -> str:
        args = dict(ops=["read", "write", "send"], objects=[INVOICE],
                    recipients=[ACCOUNTANT], expires_in=30)
        args.update(kw)
        return ok(self.p[holder].call("handle.derive", token, **{"for": for_peer}, **args))["handle"]

__all__ = ["ok", "reason", "b64", "Setup", "INVOICE", "TAXES", "ACCOUNTANT", "SEND_POOL", "PEERS"]
