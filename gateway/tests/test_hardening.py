"""Step 43 (D32-C1): a timestamped, indexed journal; admission limits; read budgets.

Admission limits and read budgets are protections, each run against the real
build and against the switch that removes it. The journal changes are not a
protection; their tests check that nothing about what it records or finds
changed, that each entry is timed, and that nothing is held in memory.
"""
import copy
import datetime

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from purser import display
from purser.broker import Broker, Denied, admission_limits, DEFAULT_LIMITS
from purser.clock import VirtualClock
from purser.journal import Journal
from purser.receiver import FakeReceiver
from purser.remote import root_message
from purser.store import VersionedStore

TO = "friend@example.test"


def office(tmp_path, vulns=(), **limits):
    key = Ed25519PrivateKey.generate()
    store = VersionedStore()
    store.create("obj-notes", b"notes")
    clock = VirtualClock()
    b = Broker(store, FakeReceiver(), clock, Journal(), db_path=tmp_path / "broker.db", vulnerabilities=vulns)
    b.register_human("matt", key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    for peer in ("client", "other", "worker"):
        b.register_peer(peer)
    b.assign_owners("matt")
    b.root_requests.caps = {"ops": ["read", "send", "derive"], "max_seconds": 3600, "budgets": {"send": 5},
                            "envelopes": {"matt": {"recipients": [TO]}}}
    b.limits.update(limits)
    return b, key


def reason(fn):
    with pytest.raises(Denied) as exc:
        fn()
    return exc.value.code, exc.value.reason


def sign_root(b, key, scope, requester="client", idem="r1"):
    rid = b.root_requests.request(requester, "matt", scope, idem)["request"]
    value = b.root_requests.row("matt", rid, person=True)
    digest = display.digest(value["display"])
    b.root_requests.decide("matt", rid, True, digest, key.sign(root_message(rid, value["fingerprint"], digest, True)))
    return b.root_requests.status(requester, rid)["handle"]


# ---- the journal ---------------------------------------------------------------------

def test_each_entry_carries_elapsed_time_and_host_utc(tmp_path):
    b, _ = office(tmp_path)
    b.clock.advance(42.5)
    root = b.issue_root("client", ops={"send"}, recipients={TO}, expires_in=300, pools={"p": 3})
    assert b.send("client", root, TO, b"hello", "s1") == "accepted"
    sent = next(e for e in b.journal.entries if e["kind"] == "send")
    assert sent["at"]["elapsed"] == pytest.approx(b.clock.now()) and sent["at"]["certain"] is True
    assert sent["at"]["utc_source"] == "host"
    when = datetime.datetime.fromisoformat(sent["at"]["utc"])
    assert abs((datetime.datetime.now(datetime.timezone.utc) - when).total_seconds()) < 60
    b.clock.certain = False
    with pytest.raises(Denied):
        b.send("client", root, TO, b"again", "s2")  # paused on an uncertain clock, and journaled
    assert b.journal.entries[-1]["at"]["certain"] is False  # time is recorded, never trusted for authority


def test_the_journal_holds_nothing_in_memory_and_finds_by_index(tmp_path):
    b, _ = office(tmp_path)
    root = b.issue_root("client", ops={"send"}, recipients={TO}, expires_in=300, pools={"p": 3})
    b.send("client", root, TO, b"one", "s1")
    entries = b.journal.entries
    did = next(e["id"] for e in entries if e["kind"] == "send")
    reopened = Broker(b.store, FakeReceiver(), VirtualClock(), Journal(), db_path=tmp_path / "broker.db")
    assert reopened.journal._mem == []
    assert [e["kind"] for e in reopened.journal.find(did)] == ["send", "outcome"]
    assert reopened.journal.outcome(did)["status"] == "accepted"
    assert len(reopened.journal) == len(entries)
    nxt = reopened.journal.record("note")
    assert nxt == f"d-{len(entries) + 1:04d}"  # numbering continues


def test_a_rolled_back_entry_leaves_no_trace(tmp_path):
    b, _ = office(tmp_path)
    before = len(b.journal)
    with pytest.raises(RuntimeError), b.lock:
        with b._tx():
            b.journal.record("phantom")
            raise RuntimeError("abandon")
    assert len(b.journal) == before and b.journal.record("real") == f"d-{before + 1:04d}"
    assert [e["kind"] for e in b.journal.entries][-1] == "real"


def test_capacity_still_bounds_new_effects(tmp_path):
    b, _ = office(tmp_path)
    root = b.issue_root("client", ops={"send"}, recipients={TO}, expires_in=300, pools={"p": 3})
    b.journal.allow_more(1)  # an effect needs room for intent and outcome
    assert reason(lambda: b.send("client", root, TO, b"x", "s1")) == ("unavailable", "journal_full")
    b.revoke_grant(root)  # protected: still recorded in the reserve
    assert b.journal.entries[-1]["kind"] == "revoke"


# ---- admission limits ----------------------------------------------------------------

def test_the_defaults_and_their_configuration():
    assert DEFAULT_LIMITS == {"connections_per_peer": 16, "connections": 256, "pending_approvals": 10,
                              "pending_root_requests": 5, "delegation_depth": 8, "sign_in_seconds": 10}
    assert admission_limits({"delegation_depth": 4})["delegation_depth"] == 4
    for bad in ({"delegation_depth": 0}, {"surprise": 1}, {"connections": True}, ["x"]):
        with pytest.raises(ValueError):
            admission_limits(bad)


@pytest.mark.parametrize("vulns", [(), ("unlimited_depth",)])
def test_delegation_depth_is_bounded(tmp_path, vulns):
    b, _ = office(tmp_path, vulns, delegation_depth=3)
    handle = b.issue_root("client", ops={"read", "derive"}, objects={"obj-notes"}, expires_in=300)
    for n in range(2):  # chains of 2 and 3 grants
        handle = b.derive("client", handle, for_peer="client", ops={"read", "derive"},
                          objects={"obj-notes"}, expires_in=200)
    deeper = lambda: b.derive("client", handle, for_peer="worker", ops={"read"}, objects={"obj-notes"},
                              expires_in=100)
    invite = lambda: b.invite("client", handle, name="far-away", ops={"read"}, objects={"obj-notes"},
                              expires_in=100)
    if vulns:
        assert b.read("worker", deeper(), "obj-notes")[1] == b"notes"
        assert invite()["code"]
    else:
        assert reason(deeper) == ("denied", "delegation_too_deep")
        assert reason(invite) == ("denied", "delegation_too_deep")


@pytest.mark.parametrize("vulns", [(), ("unlimited_pending_approvals",)])
def test_pending_approvals_are_bounded_per_lineage(tmp_path, vulns):
    b, _ = office(tmp_path, vulns, pending_approvals=2)
    ask = lambda handle, n: b.approval_request("client" if handle == mine else "other", handle, "dispatch.send",
                                               {"recipient": f"r{n}@example.test", "body": b"hi"})
    mine = b.issue_root("client", ops={"send"}, expires_in=3600, pools={"p": 5})
    theirs = b.issue_root("other", ops={"send"}, expires_in=3600, pools={"q": 5})
    ask(mine, 1), ask(mine, 2)
    if vulns:
        assert ask(mine, 3)["approval"]
        return
    assert reason(lambda: ask(mine, 3)) == ("unavailable", "too_many_pending")
    assert ask(theirs, 4)["approval"]  # another lineage has its own allowance
    b.clock.advance(301)  # requests lapse after five minutes (D19)
    assert ask(mine, 5)["approval"]


@pytest.mark.parametrize("vulns", [(), ("unlimited_root_requests",)])
def test_pending_root_requests_are_bounded_per_client(tmp_path, vulns):
    b, key = office(tmp_path, vulns, pending_root_requests=2)
    scope = {"ops": ["read"], "objects": ["obj-notes"], "budget": 0, "expires_in": 60}
    ask = lambda peer, n: b.root_requests.request(peer, "matt", {**scope, "expires_in": 60 + n}, f"r{n}")
    ask("client", 1), ask("client", 2)
    assert ask("client", 1)["status"] == "pending"  # a replay is not a new request
    if vulns:
        assert ask("client", 3)["status"] == "pending"
        return
    assert reason(lambda: ask("client", 3)) == ("unavailable", "too_many_pending")
    assert ask("other", 4)["status"] == "pending"  # each client has its own allowance
    b.clock.advance(301)  # requests expire after five minutes
    assert ask("client", 5)["status"] == "pending"


# ---- read budgets --------------------------------------------------------------------

@pytest.mark.parametrize("vulns", [(), ("unmetered_reads",)])
def test_reads_spend_a_budget(tmp_path, vulns):
    b, _ = office(tmp_path, vulns)
    handle = b.issue_root("client", ops={"read"}, objects={"obj-notes"}, expires_in=300, max_reads=2)
    assert b.describe("client", handle)["reads_left"] == 2
    b.read("client", handle, "obj-notes")
    b.read_attributed("client", handle, "obj-notes")
    if vulns:
        assert b.read("client", handle, "obj-notes")[1] == b"notes"
    else:
        assert reason(lambda: b.read("client", handle, "obj-notes")) == ("denied", "read_budget_exhausted")
        assert b.describe("client", handle)["reads_left"] == 0


@pytest.mark.parametrize("vulns", [(), ("per_grant_reads",)])
def test_a_read_budget_is_shared_down_the_tree(tmp_path, vulns):
    b, _ = office(tmp_path, vulns)
    root = b.issue_root("client", ops={"read", "derive"}, objects={"obj-notes"}, expires_in=300, max_reads=2)
    kids = [b.derive("client", root, for_peer="worker", ops={"read"}, objects={"obj-notes"}, expires_in=200,
                     max_reads=5) for _ in range(2)]  # a child's larger number can't add reads
    b.read("worker", kids[0], "obj-notes")
    b.read("worker", kids[1], "obj-notes")
    attempt = lambda: b.read("client", root, "obj-notes")
    if vulns:
        assert attempt()[1] == b"notes"
    else:
        assert reason(attempt) == ("denied", "read_budget_exhausted")
        assert [b.describe("worker", k)["reads_left"] for k in kids] == [0, 0]


def test_unlimited_reads_stay_unlimited_and_a_crash_keeps_the_count(tmp_path):
    b, _ = office(tmp_path)
    free = b.issue_root("client", ops={"read", "derive"}, objects={"obj-notes"}, expires_in=300)
    assert b.describe("client", free)["reads_left"] is None
    for _ in range(20):
        b.read("client", free, "obj-notes")
    limited = b.issue_root("client", ops={"read"}, objects={"obj-notes"}, expires_in=300, max_reads=3)
    b.read("client", limited, "obj-notes")
    again = Broker(b.store, FakeReceiver(), b.clock, Journal(), db_path=tmp_path / "broker.db")
    again.register_peer("client")
    assert again.describe("client", limited)["reads_left"] == 2
    assert reason(lambda: b.derive("client", free, for_peer="worker", ops={"read"}, expires_in=10,
                                   max_reads=-1)) == ("malformed", "schema")


def test_a_signed_root_states_its_read_budget(tmp_path):
    b, key = office(tmp_path)
    scope = {"ops": ["read"], "objects": ["obj-notes"], "budget": 0, "expires_in": 60, "max_reads": 1}
    rid = b.root_requests.request("client", "matt", scope, "r1")["request"]
    assert "max_reads: 1 document reads in all, shared with every delegate" in b.root_requests.show("matt", rid)["display"]
    plain = b.root_requests.request("client", "matt", {k: v for k, v in scope.items() if k != "max_reads"}, "r2")
    assert "max_reads" not in b.root_requests.show("matt", plain["request"])["display"]
    handle = sign_root(b, key, scope, idem="r1")
    b.read("client", handle, "obj-notes")
    assert reason(lambda: b.read("client", handle, "obj-notes")) == ("denied", "read_budget_exhausted")
    assert reason(lambda: b.root_requests.request("client", "matt", {**scope, "max_reads": -1}, "r3")) == (
        "malformed", "schema")


def test_invitations_carry_their_read_budget(tmp_path):
    b, _ = office(tmp_path)
    root = b.issue_root("client", ops={"read", "derive"}, objects={"obj-notes"}, expires_in=300)
    code = b.invite("client", root, name="remote-reader", ops={"read"}, objects={"obj-notes"},
                    expires_in=200, max_reads=1)["code"]
    enrolled = b.redeem_invite(code, b"k" * 32)
    b.read("remote-reader", enrolled["handle"], "obj-notes")
    assert reason(lambda: b.read("remote-reader", enrolled["handle"], "obj-notes")) == (
        "denied", "read_budget_exhausted")


def test_outcome_is_the_latest_one_recorded(tmp_path):
    b, _ = office(tmp_path)
    with b.lock, b._tx():
        did = b.journal.record("send", grant="g-1")
        b.journal.record("outcome", protected=True, decision=did, status="uncertain")
        b.journal.record("outcome", protected=True, decision=did, status="accepted")
    assert b.journal.outcome(did)["status"] == "accepted"
    assert [e["kind"] for e in b.journal.find(did)] == ["send", "outcome", "outcome"]


def test_entries_from_before_the_index_are_still_found(tmp_path):
    """Migration 9 copies each existing entry's references into the indexed columns."""
    from test_migrations import copy_of, open_broker
    db, _ = copy_of("step40", tmp_path)
    b, _ = open_broker(db)
    old = [e for e in b.journal.entries if e["kind"] == "outcome" and "at" not in e]
    assert old  # the saved state has settled effects, recorded before entries carried time
    for e in old:
        found = b.journal.find(e["decision"])
        assert [x["id"] for x in found][0] == e["decision"] and e in found
        assert b.journal.outcome(e["decision"]) is not None
    assert b.journal.of_kinds(("outcome",)) == [e for e in b.journal.entries if e["kind"] == "outcome"]
