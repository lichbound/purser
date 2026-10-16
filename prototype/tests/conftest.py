from __future__ import annotations

from dataclasses import dataclass

import pytest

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


@pytest.fixture
def make_world():
    def make(vulns=(), journal_capacity=None) -> World:
        store = VersionedStore()
        store.create(INVOICE, b"invoice v1", name="invoice.txt")
        store.create(TAXES, b"taxes v1", name="taxes.txt")
        receiver = FakeReceiver()
        clock = VirtualClock()
        journal = Journal(journal_capacity)
        broker = Broker(store, receiver, clock, journal, vulnerabilities=vulns)
        for peer in ("client", "service", "worker", "worker2", "intruder"):
            broker.register_peer(peer)
        client = broker.issue_root(
            "client", ops={"read", "write", "send", "derive"}, objects={INVOICE},
            recipients={ACCOUNTANT}, expires_in=60, pools={SEND_POOL: 1},
        )
        service = broker.issue_root(
            "service", ops={"read", "write", "derive"}, objects={INVOICE, TAXES},
            expires_in=3600,
        )
        return World(broker, store, receiver, clock, journal, client, service)

    return make


@pytest.fixture
def world(make_world) -> World:
    return make_world()
