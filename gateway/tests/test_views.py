"""Object views: a grant can read more than it may write, and see an input at one version only.

The report workflow (D22) needs both. An analyst reads its input and writes
its draft, and must not be able to rewrite the input. It must also see the
exact input version the person commissioned, not whatever is newest.
"""

import pytest

from purser.broker import Broker, Denied
from purser.clock import VirtualClock
from purser.journal import Journal
from purser.receiver import FakeReceiver
from purser.store import VersionedStore

INPUT, DRAFT, OTHER = "obj-input-a", "obj-draft-a", "obj-draft-b"


def denied(fn, *a, **kw):
    with pytest.raises(Denied) as exc:
        fn(*a, **kw)
    return exc.value.reason


class Desk:
    def __init__(self, vulns=(), db=":memory:"):
        self.store = VersionedStore()
        for oid in (INPUT, DRAFT, OTHER):
            self.store.create(oid, f"{oid} v1".encode())
        self.vulns, self.db = vulns, db
        self.open()
        self.root = self.b.issue_root("coordinator", ops={"read", "write", "derive", "send"},
                                      objects={INPUT, DRAFT, OTHER}, recipients={"acct@firm.example"},
                                      expires_in=3600)
        self.b.write("coordinator", self.root, INPUT, 1, b"input v2, edited later")
        self.analyst = self.b.derive("coordinator", self.root, for_peer="analyst",
                                     ops={"read", "write", "send", "derive"}, objects={INPUT, DRAFT},
                                     recipients={"acct@firm.example"}, writes={DRAFT}, pins={INPUT: 1},
                                     expires_in=600)

    def open(self):
        self.b = Broker(self.store, FakeReceiver(), VirtualClock(), Journal(),
                        vulnerabilities=self.vulns, db_path=self.db)
        for peer in ("coordinator", "analyst", "helper"):
            self.b.register_peer(peer)


@pytest.fixture
def d():
    return Desk()


@pytest.mark.parametrize("vulns, blocked", [((), True), (("flat_writes",), False)],
                         ids=["real", "flat_writes"])
def test_an_analyst_writes_its_draft_and_not_its_input(vulns, blocked):
    d = Desk(vulns)
    assert d.b.write("analyst", d.analyst, DRAFT, 1, b"my analysis") == 2
    if blocked:
        assert denied(d.b.write, "analyst", d.analyst, INPUT, 2, b"tampered") == "out_of_scope"
        assert d.store.latest(INPUT).data == b"input v2, edited later"
    else:
        d.b.write("analyst", d.analyst, INPUT, 2, b"tampered")  # flat_writes: the input changes
        assert d.store.latest(INPUT).data == b"tampered"


@pytest.mark.parametrize("vulns, blocked", [((), True), (("unpinned_reads",), False)],
                         ids=["real", "unpinned_reads"])
def test_a_pinned_input_is_read_at_its_version_only(vulns, blocked):
    d = Desk(vulns)
    if blocked:
        assert d.b.read("analyst", d.analyst, INPUT) == (1, f"{INPUT} v1".encode())  # not v2
        assert denied(d.b.read, "analyst", d.analyst, INPUT, version=2) == "out_of_scope"
    else:
        assert d.b.read("analyst", d.analyst, INPUT) == (2, b"input v2, edited later")


def test_a_pinned_object_is_never_writable(d):
    pinned_and_listed = d.b.derive("coordinator", d.root, for_peer="helper", ops={"read", "write"},
                                   objects={INPUT}, writes={INPUT}, pins={INPUT: 2}, expires_in=60)
    assert denied(d.b.write, "helper", pinned_and_listed, INPUT, 2, b"x") == "out_of_scope"


def test_without_a_write_scope_every_unpinned_object_is_writable(d):
    legacy = d.b.derive("coordinator", d.root, for_peer="helper", ops={"read", "write"},
                        objects={DRAFT, OTHER}, expires_in=60)
    assert d.b.write("helper", legacy, OTHER, 1, b"ok") == 2


def test_describe_shows_the_view(d):
    view = d.b.describe("analyst", d.analyst)
    assert view["writes"] == [DRAFT] and view["pins"] == {INPUT: 1}


def test_a_child_inherits_the_view(d):
    child = d.b.derive("analyst", d.analyst, for_peer="helper", ops={"read", "write"},
                       objects={INPUT, DRAFT}, expires_in=60)
    assert d.b.read("helper", child, INPUT)[0] == 1
    assert denied(d.b.write, "helper", child, INPUT, 2, b"x") == "out_of_scope"
    assert d.b.describe("helper", child)["pins"] == {INPUT: 1}


@pytest.mark.parametrize("kw", [
    dict(pins={INPUT: 2}),                   # repin the input to another version
    dict(writes={INPUT, DRAFT}),             # make the input writable
    dict(writes={DRAFT, OTHER}),             # a write scope outside the objects
    dict(pins={OTHER: 1}),                   # a pin outside the objects
], ids=["repin", "write-the-input", "writes-outside", "pin-outside"])
def test_a_child_cant_loosen_the_view(d, kw):
    assert denied(d.b.derive, "analyst", d.analyst, for_peer="helper", ops={"read", "write"},
                  objects={INPUT, DRAFT}, expires_in=60, **kw) == "not_narrower"


def test_a_child_can_tighten_the_view(d):
    child = d.b.derive("coordinator", d.root, for_peer="helper", ops={"read", "write"},
                       objects={DRAFT, OTHER}, writes={OTHER}, pins={DRAFT: 1}, expires_in=60)
    assert denied(d.b.write, "helper", child, DRAFT, 1, b"x") == "out_of_scope"
    assert d.b.write("helper", child, OTHER, 1, b"ok") == 2


def test_attachments_follow_the_pin(d):
    assert d.b.mail_send("analyst", d.analyst, to=["acct@firm.example"], subject="s", body="b",
                         attachments=[{"object": INPUT}], idem="m-1") == "accepted"
    sent = [e for e in d.b.journal.entries if e["kind"] == "mail"][0]
    assert sent["mail"]["attachments"] == [[INPUT, 1]]  # the pinned version, not the latest
    assert denied(d.b.mail_send, "analyst", d.analyst, to=["acct@firm.example"], subject="s", body="b",
                  attachments=[{"object": INPUT, "version": 2}], idem="m-2") == "out_of_scope"


def test_an_invitation_carries_the_view(d):
    inv = d.b.invite("coordinator", d.root, name="remote-analyst", ops={"read", "write"},
                     objects={INPUT, DRAFT}, writes={DRAFT}, pins={INPUT: 1}, expires_in=600)
    got = d.b.redeem_invite(inv["code"], b"k" * 32)
    assert got["pins"] == {INPUT: 1} and got["writes"] == [DRAFT]
    assert d.b.read("remote-analyst", got["handle"], INPUT)[0] == 1
    assert denied(d.b.write, "remote-analyst", got["handle"], INPUT, 2, b"x") == "out_of_scope"


def test_the_view_survives_a_restart(tmp_path):
    d = Desk(db=tmp_path / "b.db")
    d.b.db.close()
    d.open()
    assert d.b.read("analyst", d.analyst, INPUT)[0] == 1
    assert denied(d.b.write, "analyst", d.analyst, INPUT, 2, b"x") == "out_of_scope"


def test_malformed_pins_are_refused(d):
    for pins in ({INPUT: "1"}, [INPUT], {1: 1}):
        assert denied(d.b.derive, "coordinator", d.root, for_peer="helper", ops={"read"},
                      objects={INPUT}, pins=pins, expires_in=60) == "schema"


def test_an_approver_cant_approve_a_write_their_view_forbids():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from purser import display
    from purser.remote import approval_message

    store = VersionedStore()
    for oid in (INPUT, DRAFT):
        store.create(oid, b"v1")
    b = Broker(store, FakeReceiver(), VirtualClock(), Journal())
    key = Ed25519PrivateKey.generate()
    b.register_human("person", key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    b.register_peer("agent")
    person = b.issue_root("person", ops={"read", "write", "derive"}, objects={INPUT, DRAFT},
                          writes={DRAFT}, expires_in=600)
    agent = b.derive("person", person, for_peer="agent", ops={"read", "write"}, objects={DRAFT},
                     expires_in=300)
    aid = b.approval_request("agent", agent, "obj.write", {"object": INPUT, "expect_version": 1,
                                                          "data": b"rewritten"})["approval"]
    shown = b.approval_show("person", person, aid)
    digest = display.digest(shown["display"])
    sig = key.sign(approval_message(aid, "obj.write", shown["fingerprint"], digest, True))
    assert denied(b.approval_decide, "person", person, aid, True, sig, digest) == "out_of_scope"


def test_a_child_without_a_write_scope_inherits_its_parents(d):
    """An unpinned object the parent may only read stays read-only for the child."""
    reader = d.b.derive("coordinator", d.root, for_peer="analyst", ops={"read", "write", "derive"},
                        objects={DRAFT, OTHER}, writes={DRAFT}, expires_in=600)
    child = d.b.derive("analyst", reader, for_peer="helper", ops={"read", "write"},
                       objects={DRAFT, OTHER}, expires_in=60)
    assert d.b.read("helper", child, OTHER)[0] == 1
    assert denied(d.b.write, "helper", child, OTHER, 1, b"x") == "out_of_scope"
    assert d.b.write("helper", child, DRAFT, 1, b"ok") == 2
