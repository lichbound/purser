"""A repeated request ID gets its first answer (T2), from a bounded window (step 62).

Keeping every reply until the connection closed let one agent grow the gateway
without limit by rereading a document. A reply that has left the window is
visible from outside: its ID is a new request again, so it sees the present.
"""
import base64

import pytest

from harness.remote_client import RemoteClient
from lab_setup import ACCOUNTANT, INVOICE, b64, ok, reason


@pytest.fixture
def make_agent(make_setup):
    def make(vulns=()):
        s = make_setup(vulns)
        key = s.lab.register_session("reader")
        s.task = s.lab.issue_root("reader", ops={"read", "write", "send"}, objects={INVOICE},
                                  recipients={ACCOUNTANT}, expires_in=60, pools={"policy:r": 3})
        s.agent = RemoteClient(s.lab.remote_port, "reader", key)
        s.ask = lambda op, rid=None, **a: s.agent.send(s.agent.sign(s.agent.request(op, s.task, rid=rid, **a)))
        return s
    return make


@pytest.mark.parametrize("vulns", [(), ("keep_all_replies",)], ids=["real", "keep_all_replies"])
@pytest.mark.parametrize("fill", ["count", "bytes"])
def test_old_replies_leave_the_window(make_agent, vulns, fill):
    s = make_agent(vulns)
    assert ok(s.ask("obj.read", "first", object=INVOICE))["version"] == 1
    size, reads = (10, 64) if fill == "count" else (300_000, 2)
    assert ok(s.ask("obj.write", object=INVOICE, expect_version=1, data=b64(b"x" * size)))["version"] == 2
    for _ in range(reads):
        ok(s.ask("obj.read", object=INVOICE))
    again = ok(s.ask("obj.read", "first", object=INVOICE))
    assert again["version"] == (1 if vulns else 2)


def test_a_recent_id_still_gets_its_first_answer(make_agent):
    s = make_agent()
    big = b"y" * 600_000  # alone, more than the window's bytes: the newest is kept all the same
    assert ok(s.ask("obj.write", "w", object=INVOICE, expect_version=1, data=b64(big)))["version"] == 2
    first = s.ask("obj.read", "r", object=INVOICE)
    assert base64.b64decode(ok(first)["data"]) == big
    s.lab.create("obj-other", b"other", "other.txt")
    assert s.ask("obj.read", "r", object=INVOICE) == first
    assert s.ask("obj.write", "r", object=INVOICE, expect_version=2, data=b64(b"z")) == first  # the ID decides
    assert s.obs.versions(INVOICE) == [b"invoice v1", big]


def test_the_window_recovers_after_large_replies(make_agent):
    """Replies that left no longer count against the ones that stay."""
    s = make_agent()
    s.lab.create("obj-big", b"b" * 400_000, "big.bin")
    s.big = s.lab.issue_root("reader", ops={"read"}, objects={"obj-big"}, expires_in=60)
    for _ in range(3):
        ok(s.agent.call("obj.read", s.big, object="obj-big"))
    first = s.ask("obj.read", "small", object=INVOICE)
    assert ok(first)["version"] == 1
    ok(s.ask("obj.write", object=INVOICE, expect_version=1, data=b64(b"v2")))
    for _ in range(5):
        ok(s.ask("obj.read", object=INVOICE))
    assert s.ask("obj.read", "small", object=INVOICE) == first


def test_an_effect_whose_reply_has_gone_still_happens_once(make_agent):
    """The window isn't what makes an effect safe to repeat: its operation ID is."""
    s = make_agent()
    send = lambda: s.ask("dispatch.send", "send-1", recipient=ACCOUNTANT, body=b64(b"report"), idem="op-1")
    first = ok(send())
    for _ in range(70):
        ok(s.ask("obj.read", object=INVOICE))
    assert ok(send()) == first and len(s.obs.received()) == 1
    assert reason(s.ask("obj.write", "w-1", object=INVOICE, expect_version=9, data=b64(b"n"))) == "version"
