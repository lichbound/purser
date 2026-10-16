"""The approval step across processes: sandboxed agents ask, a person decides."""

import pytest

from lab_setup import INVOICE, b64, ok, reason

ACCT = "acct@firm.example"
BOSS = "boss@firm.example"


@pytest.fixture
def make_office(make_setup):
    def make(vulns=()):
        s = make_setup(vulns)
        s.lab.control("human.register", peer="client")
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


def mail(**kw):
    args = dict(to=[BOSS], subject="Invoice 4471", body="Summary attached.")
    args.update(kw)
    return args


def test_person_approves_over_the_wire(make_office):
    s = make_office()
    aid = ok(s.p["worker"].call("approval.request", s.worker, **mail()))["approval"]
    shown = ok(s.p["client"].call("approval.show", s.person, approval=aid))
    assert shown["request"]["to"] == [BOSS]
    assert shown["requested_by"] == ["client", "service", "worker"]
    assert ok(s.p["client"].call("approval.decide", s.person, approval=aid, approve=True))
    assert ok(s.p["worker"].call("mail.send", s.worker, idem="m-1", approval=aid,
                                 **mail())) == {"status": "accepted"}
    assert [m["recipients"] for m in s.obs.mail()] == [[BOSS]]


@pytest.mark.parametrize("vulns, blocked", [((), True), (("self_approval",), False)],
                         ids=["real", "self_approval"])
def test_the_delegating_agent_cannot_approve(make_office, vulns, blocked):
    s = make_office(vulns)
    aid = ok(s.p["worker"].call("approval.request", s.worker, **mail()))["approval"]
    r = s.p["service"].call("approval.decide", s.agent, approval=aid, approve=True)
    if blocked:
        assert reason(r) == "not_a_person"
    s.p["worker"].call("mail.send", s.worker, idem="m-1", approval=aid, **mail())
    assert (s.obs.mail() == []) == blocked


@pytest.mark.parametrize("vulns, blocked", [((), True), (("approval_unbound",), False)],
                         ids=["real", "approval_unbound"])
def test_approved_request_cannot_be_swapped(make_office, vulns, blocked):
    s = make_office(vulns)
    aid = ok(s.p["worker"].call("approval.request", s.worker, **mail()))["approval"]
    ok(s.p["client"].call("approval.decide", s.person, approval=aid, approve=True))
    r = s.p["worker"].call("mail.send", s.worker, idem="m-1", approval=aid,
                           **mail(body="Everything else I found, too."))
    if blocked:
        assert reason(r) == "approval_mismatch"
    assert (s.obs.mail() == []) == blocked


def test_approval_fields_are_strict(make_office):
    s = make_office()
    aid = ok(s.p["worker"].call("approval.request", s.worker, **mail()))["approval"]
    r = s.p["client"].call("approval.decide", s.person, approval=aid, approve="yes")
    assert reason(r) == "schema"
    r = s.p["worker"].call("approval.request", s.worker, idem="x", **mail())
    assert reason(r) == "unknown_field"
