"""Model tests for durability, crash recovery, and reconciliation (T8, T9).

A crash is an exception raised at a named point, so the broker stops
exactly there. A restart is a new Broker on the same database file and
store. The process tests repeat the important cases with a real SIGKILL.
"""

import pytest

from fourth_proto.broker import Broker, Denied
from fourth_proto.clock import VirtualClock
from fourth_proto.journal import Journal
from fourth_proto.receiver import FakeReceiver
from fourth_proto.store import VersionedStore

from test_t1_scope import once
from world import ACCOUNTANT, INVOICE, SEND_POOL


class Crash(Exception):
    pass


def crash(_attempt):
    raise Crash()


class Durable:
    """One machine's persistent state, and brokers started on it."""

    def __init__(self, tmp_path, vulns=()):
        self.db = tmp_path / "broker.db"
        self.store = VersionedStore()
        self.store.create(INVOICE, b"invoice v1", name="invoice.txt")
        self.receiver = FakeReceiver()
        self.vulns = vulns
        self.broker = self.start()
        for peer in ("client", "worker", "intruder"):
            self.broker.register_peer(peer)
        self.client = self.broker.issue_root(
            "client", ops={"read", "write", "send", "derive"}, objects={INVOICE},
            recipients={ACCOUNTANT}, expires_in=60, pools={SEND_POOL: 1})
        self.worker = self.broker.derive("client", self.client, for_peer="worker",
                                         ops={"read", "write", "send"}, objects={INVOICE},
                                         recipients={ACCOUNTANT}, expires_in=30)

    def start(self) -> Broker:
        b = Broker(self.store, self.receiver, VirtualClock(), Journal(),
                   vulnerabilities=self.vulns, db_path=self.db)
        for peer in ("client", "worker", "intruder"):
            b.register_peer(peer)
        return b

    def restart(self) -> list[dict]:
        self.broker.db.close()
        self.broker = self.start()
        return self.broker.recover()

    def versions(self):
        return [v.data for v in self.store.history(INVOICE)]


@pytest.fixture
def m(tmp_path):
    return Durable(tmp_path)


def write(m, data=b"invoice v2"):
    return m.broker.write("worker", m.worker, INVOICE, 1, data)


def send(m, idem="op-1", body=b"report"):
    return m.broker.send("worker", m.worker, ACCOUNTANT, body, idem)


# ---- state survives a restart ---------------------------------------------

def test_handles_bindings_and_revocations_survive_restart(m):
    m.broker.revoke("client", m.worker)
    m.restart()
    with pytest.raises(Denied) as exc:
        m.broker.read("worker", m.worker, INVOICE)
    assert exc.value.reason == "revoked"
    with pytest.raises(Denied) as exc:
        m.broker.read("intruder", m.client, INVOICE)
    assert exc.value.reason == "wrong_peer"


def test_elapsed_time_survives_restart(m):
    m.broker.clock.advance(20)
    m.restart()
    assert m.broker.clock.now() == 20
    m.broker.clock.advance(10)
    with pytest.raises(Denied) as exc:
        write(m)
    assert exc.value.reason == "expired"


def test_spent_budget_and_operation_ids_survive_restart(m):
    assert send(m) == "accepted"
    m.restart()
    assert send(m) == "accepted"  # same operation ID: the original status, no resend
    with pytest.raises(Denied) as exc:
        send(m, "op-2")
    assert exc.value.reason == "budget_exhausted"
    assert len(m.receiver.log) == 1


# ---- crashes during a write ------------------------------------------------

def test_crash_before_intent_leaves_no_trace(m):
    m.broker.on("write.admitted", once(crash))
    with pytest.raises(Crash):
        write(m)
    assert m.restart() == []
    assert m.versions() == [b"invoice v1"]
    assert write(m) == 2


def test_crash_after_intent_before_publish_is_not_published(m):
    m.broker.on("write.intent", once(crash))
    with pytest.raises(Crash):
        write(m)
    (rec,) = m.restart()
    assert rec["status"] == "not_published"
    assert m.versions() == [b"invoice v1"]
    assert write(m) == 2  # the same version number is free again


def test_crash_after_publish_before_outcome_is_recovered_as_published(m):
    m.broker.on("write.published", once(crash))
    with pytest.raises(Crash):
        write(m)
    (rec,) = m.restart()
    assert rec["status"] == "published"
    v = m.store.latest(INVOICE)
    assert v.data == b"invoice v2" and v.attribution["decision"] == rec["decision"]
    with pytest.raises(Denied) as exc:
        write(m, b"replayed")  # the worker never saw a reply, but the write happened
    assert exc.value.code == "conflict"


# ---- crashes during a send -------------------------------------------------

def pool(m):
    p = m.broker.pool(SEND_POOL)
    return p.reserved, p.spent


def test_crash_after_intent_before_handoff_is_uncertain_until_reconciled(m):
    m.broker.on("send.intent", once(crash))
    with pytest.raises(Crash):
        send(m)
    (rec,) = m.restart()
    assert rec["status"] == "uncertain"
    assert pool(m) == (1, 0)                  # held: a crash isn't evidence of no send
    assert send(m) == "uncertain"             # retry doesn't send blind
    assert m.receiver.log == []

    assert [r["status"] for r in m.broker.reconcile()] == ["failed"]
    assert pool(m) == (0, 0)                  # the receiver's answer releases it
    assert send(m, "op-2") == "accepted"


def test_crash_after_handoff_before_outcome_reconciles_to_accepted(m):
    m.broker.on("send.handed", once(crash))
    with pytest.raises(Crash):
        send(m)
    m.restart()
    assert pool(m) == (1, 0)
    assert [r["status"] for r in m.broker.reconcile()] == ["accepted"]
    assert pool(m) == (0, 1)
    with pytest.raises(Denied):
        send(m, "op-2")
    assert len(m.receiver.log) == 1


def test_lost_ack_then_restart_stays_uncertain(m):
    m.receiver.mode = "lose_ack"
    assert send(m) == "uncertain"
    m.receiver.mode = "accept"
    assert m.restart() == []                  # already resolved as uncertain
    assert send(m) == "uncertain"
    assert pool(m) == (1, 0)
    assert len(m.receiver.log) == 1


# ---- the final check at handoff ------------------------------------------

@pytest.mark.parametrize("vulns, blocked", [((), True), (("no_commit_recheck",), False)])
def test_revocation_between_intent_and_handoff_cancels_the_send(tmp_path, vulns, blocked):
    m = Durable(tmp_path, vulns)
    m.broker.on("send.intent", once(lambda a: m.broker.revoke_grant(m.client)))
    try:
        send(m)
    except Denied as exc:
        assert exc.reason == "revoked"
    assert (m.receiver.log == []) == blocked
    if blocked:
        assert pool(m) == (0, 0)  # the live gate proves nothing went out


# ---- the journal's protected reserve --------------------------------------

def test_full_journal_refuses_effects_but_still_records_revocation(m):
    m.broker.journal.allow_more(0)
    with pytest.raises(Denied) as exc:
        write(m)
    assert exc.value.reason == "journal_full"
    with pytest.raises(Denied):
        send(m)
    m.broker.revoke("client", m.worker)
    assert m.broker.journal.entries[-1]["kind"] == "revoke"
    assert m.versions() == [b"invoice v1"] and m.receiver.log == []
