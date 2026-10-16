"""The approval step across processes: sandboxed agents ask, a person decides."""

import base64

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from lab_setup import INVOICE, b64, ok, reason
from purser import display
from purser.remote import approval_message

ACCT = "acct@firm.example"
BOSS = "boss@firm.example"


@pytest.fixture
def make_office(make_setup):
    def make(vulns=()):
        s = make_setup(vulns)
        s.person_key = s.lab.register_person("client")
        s.person = s.lab.issue_root("client", ops={"read", "send", "derive"}, objects={INVOICE},
                                    recipients={ACCT, BOSS}, expires_in=3600,
                                    pools={"policy:person": 5})
        s.agent = ok(s.p["client"].call("handle.derive", s.person, **{"for": "service"},
                                        ops=["read", "send", "derive"], objects=[INVOICE],
                                        recipients=[ACCT, BOSS], expires_in=1800))["handle"]
        s.worker = ok(s.p["service"].call("handle.derive", s.agent, **{"for": "worker"},
                                          ops=["read", "send"], objects=[INVOICE],
                                          recipients=[ACCT], expires_in=900))["handle"]
        return s
    return make


def ask(s, effect, args, peer="worker", handle=None):
    """approval.request names its effect in an argument called "op", so build the frame directly."""
    f = s.p[peer].frame("approval.request", handle or s.worker)
    f["args"] = {"op": effect, "args": args}
    return s.p[peer].send_frame(f)


def decide(s, peer, handle, aid, approve=True, key=None, op="mail.send", shown=None):
    """The person's device shows the gateway's description (or `shown`) and signs it."""
    key = key or s.person_key
    record = ok(s.p["client"].call("approval.show", s.person, approval=aid))
    digest = display.digest(record["display"] if shown is None else shown)
    sig = key.sign(approval_message(aid, op, record["fingerprint"], digest, approve))
    return s.p[peer].call("approval.decide", handle, approval=aid, approve=approve,
                          signature=base64.b64encode(sig).decode(), display_sha256=digest)


def mail(**kw):
    args = dict(to=[BOSS], subject="Invoice 4471", body="Summary attached.")
    args.update(kw)
    return args


def test_person_approves_over_the_wire(make_office):
    s = make_office()
    aid = ok(ask(s, "mail.send", mail()))["approval"]
    shown = ok(s.p["client"].call("approval.show", s.person, approval=aid))
    assert shown["request"]["to"] == [BOSS]
    assert shown["requested_by"] == ["client", "service", "worker"]
    assert ok(decide(s, "client", s.person, aid))
    assert ok(s.p["worker"].call("mail.send", s.worker, idem="m-1", approval=aid,
                                 **mail())) == {"status": "accepted"}
    assert [m["recipients"] for m in s.obs.mail()] == [[BOSS]]


@pytest.mark.parametrize("vulns, blocked",
                         [((), True), (("self_approval",), True),
                          (("self_approval", "unsigned_approval"), False)],
                         ids=["real", "self_approval-only", "both-off"])
def test_the_delegating_agent_cannot_approve(make_office, vulns, blocked):
    """Not a person, and no person's key: both layers must be off to get through."""
    s = make_office(vulns)
    request = ok(ask(s, "mail.send", mail()))
    aid = request["approval"]
    r = decide(s, "service", s.agent, aid, key=Ed25519PrivateKey.generate())
    if blocked:
        assert reason(r) in ("not_a_person", "bad_signature")
    s.p["worker"].call("mail.send", s.worker, idem="m-1", approval=aid, **mail())
    assert (s.obs.mail() == []) == blocked


@pytest.mark.parametrize("vulns, blocked", [((), True), (("approval_unbound",), False)],
                         ids=["real", "approval_unbound"])
def test_approved_request_cannot_be_swapped(make_office, vulns, blocked):
    s = make_office(vulns)
    aid = ok(ask(s, "mail.send", mail()))["approval"]
    ok(decide(s, "client", s.person, aid))
    r = s.p["worker"].call("mail.send", s.worker, idem="m-1", approval=aid,
                           **mail(body="Everything else I found, too."))
    if blocked:
        assert reason(r) == "approval_mismatch"
    assert (s.obs.mail() == []) == blocked


def test_approval_fields_are_strict(make_office):
    s = make_office()
    aid = ok(ask(s, "mail.send", mail()))["approval"]
    r = s.p["client"].call("approval.decide", s.person, approval=aid, approve="yes",
                           signature=b64(b"x"), display_sha256="x")
    assert reason(r) == "schema"
    r = s.p["client"].call("approval.decide", s.person, approval=aid, approve=True)
    assert reason(r) == "schema"  # no signature at all
    r = ask(s, "mail.send", mail(idem="x"))
    assert reason(r) == "schema"  # an extra field inside the effect's arguments


def test_approved_write_over_the_wire(make_office):
    s = make_office()
    s.lab.create("obj-budget", b"budget v1", "budget.txt")
    person = s.lab.issue_root("client", ops={"read", "write", "derive"},
                              objects={INVOICE, "obj-budget"}, expires_in=3600)
    writer = ok(s.p["client"].call("handle.derive", person, **{"for": "worker"},
                                   ops=["read", "write"], objects=[INVOICE],
                                   expires_in=900))["handle"]
    args = {"object": "obj-budget", "expect_version": 1, "data": b64(b"budget v2")}
    aid = ok(ask(s, "obj.write", args, handle=writer))["approval"]
    shown = ok(s.p["client"].call("approval.show", person, approval=aid))
    assert shown["preview"]["data"]["text"] == "budget v2"
    digest = display.digest(shown["display"])
    sig = s.person_key.sign(approval_message(aid, "obj.write", shown["fingerprint"], digest, True))
    ok(s.p["client"].call("approval.decide", person, approval=aid, approve=True,
                          signature=base64.b64encode(sig).decode(), display_sha256=digest))

    r = s.p["worker"].call("obj.write", writer, object="obj-budget", expect_version=1,
                           data=b64(b"budget v2"), approval=aid)
    assert ok(r) == {"version": 2}
    assert s.obs.versions("obj-budget") == [b"budget v1", b"budget v2"]
    assert s.obs.attribution("obj-budget", 2)["requested_by"] == ["client", "worker"]


def test_a_surface_without_the_persons_key_cannot_approve_over_the_wire(make_office):
    s = make_office()
    aid = ok(ask(s, "mail.send", mail()))["approval"]
    r = decide(s, "client", s.person, aid, key=Ed25519PrivateKey.generate())
    assert reason(r) == "bad_signature"
    s.p["worker"].call("mail.send", s.worker, idem="m-1", approval=aid, **mail())
    assert s.obs.mail() == []
