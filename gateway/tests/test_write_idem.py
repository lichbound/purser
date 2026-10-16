"""Operation IDs on writes: a retry after a lost reply returns the first result.

Without one, a writer whose reply was lost sees a version conflict on retry
and can't tell whether its own write landed. A naive client then re-reads
and writes again, publishing the same change twice.
"""

import pytest

from purser.broker import Broker, Denied
from purser.clock import VirtualClock
from purser.journal import Journal
from purser.receiver import FakeReceiver
from purser.store import VersionedStore

DOC = "obj-doc"

def denied(fn, *a, **kw):
    with pytest.raises(Denied) as exc:
        fn(*a, **kw)
    return exc.value.reason

class Desk:
    def __init__(self, vulns=(), db=":memory:"):
        self.store, self.vulns, self.db = VersionedStore(), vulns, db
        self.store.create(DOC, b"v1")
        self.open()
        self.w = self.b.issue_root("writer", ops={"read", "write"}, objects={DOC}, expires_in=600)

    def open(self):
        self.b = Broker(self.store, FakeReceiver(), VirtualClock(), Journal(),
                        vulnerabilities=self.vulns, db_path=self.db)
        self.b.register_peer("writer")

    def write(self, data=b"v2", expect=1, idem="w-1"):
        return self.b.write("writer", self.w, DOC, expect, data, idem=idem)

    def versions(self):
        return [v.data for v in self.store.history(DOC)]

@pytest.mark.parametrize("vulns, once", [((), True), (("no_write_idem",), False)],
                         ids=["real", "no_write_idem"])
def test_a_retry_after_a_lost_reply_doesnt_write_twice(vulns, once):
    d = Desk(vulns)
    d.write()  # landed, but suppose the reply was lost
    if once:
        assert d.write() == 2  # the retry gets the first result
    else:
        assert denied(d.write) == "version"  # the writer can't tell; so it re-reads...
        latest = d.b.read("writer", d.w, DOC)[0]
        d.write(expect=latest, idem="w-1-again")  # ...and writes the same change again
    assert d.versions() == ([b"v1", b"v2"] if once else [b"v1", b"v2", b"v2"])

def test_the_same_id_with_other_content_is_refused():
    d = Desk()
    d.write()
    assert denied(d.write, data=b"something else") == "replay_mismatch"
    assert denied(d.write, expect=2) == "replay_mismatch"  # another base is another write

def test_ids_are_scoped_to_the_lineage():
    d = Desk()
    other = d.b.issue_root("writer", ops={"write"}, objects={DOC}, expires_in=600)
    d.write()
    assert d.b.write("writer", other, DOC, 2, b"v3", idem="w-1") == 3  # same ID, other root

def test_a_retry_after_a_restart_returns_the_version(tmp_path):
    d = Desk(db=tmp_path / "b.db")
    d.write()
    d.b.db.close()
    d.open()
    assert d.write() == 2
    assert d.versions() == [b"v1", b"v2"]

def test_a_crash_after_publishing_is_settled_by_recovery():
    d = Desk()

    def crash(_):
        raise RuntimeError("crash after publish, before the outcome")
    d.b.on("write.published", crash)
    with pytest.raises(RuntimeError):
        d.write()
    d.b._hooks.clear()
    assert denied(d.write) == "in_progress"  # no outcome yet: it may still be running
    d.b.recover()
    assert d.write() == 2  # recovery found the version: the retry returns it
    assert d.versions() == [b"v1", b"v2"]

def test_a_crash_before_publishing_lets_the_retry_run():
    d = Desk()

    def crash(_):
        raise RuntimeError("crash after the intent, before publishing")
    d.b.on("write.intent", crash)
    with pytest.raises(RuntimeError):
        d.write()
    d.b._hooks.clear()
    d.b.recover()  # never published
    assert d.write() == 2  # nothing happened, so the retry writes
    assert d.versions() == [b"v1", b"v2"]

def test_without_an_id_writes_behave_as_before():
    d = Desk()
    assert d.b.write("writer", d.w, DOC, 1, b"v2") == 2
    assert denied(d.b.write, "writer", d.w, DOC, 1, b"v2") == "version"

def test_malformed_ids():
    d = Desk()
    for idem in ("", "x" * 201, 7):
        assert denied(d.write, idem=idem) == "schema"
