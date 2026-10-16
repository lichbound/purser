"""Phase 1 model fixtures: constants and the in-process World."""

from __future__ import annotations

from dataclasses import dataclass

from fourth_proto.broker import Broker
from fourth_proto.clock import VirtualClock
from fourth_proto.journal import Journal
from fourth_proto.receiver import FakeReceiver
from fourth_proto.store import VersionedStore

INVOICE = "obj-invoice"
TAXES = "obj-taxes"
ACCOUNTANT = "accountant"
STRANGER = "stranger"
SEND_POOL = "policy:accountant-send"


@dataclass
class World:
    broker: Broker
    store: VersionedStore
    receiver: FakeReceiver
    clock: VirtualClock
    journal: Journal
    client: str  # the client's root handle: invoice only, one send to the accountant
    service: str  # the shared service's own handle: it can also reach taxes

    def derive_for(self, holder: str, token: str, peer: str, **kw) -> str:
        defaults = dict(ops={"read", "write", "send"}, objects={INVOICE},
                        recipients={ACCOUNTANT}, expires_in=30)
        return self.broker.derive(holder, token, for_peer=peer, **{**defaults, **kw})
