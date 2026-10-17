"""Inviting a remote agent: a single-use code for one new peer, within the inviter's grant."""

import pytest

from purser.broker import Broker, Denied
from purser.clock import VirtualClock
from purser.journal import Journal
from purser.receiver import FakeReceiver
from purser.store import VersionedStore

INVOICE, TAXES = "obj-invoice", "obj-taxes"
KEY, OTHER_KEY = b"k" * 32, b"x" * 32


def denied(fn, *a, **kw):
    with pytest.raises(Denied) as exc:
        fn(*a, **kw)
    return exc.value.reason


class Desk:
    """A service agent that may read the invoice and invite helpers to."""

    def __init__(self, path, vulns=()):
        self.path, self.vulns, self.clock = path, vulns, VirtualClock()
        self.open()
        self.store.create(INVOICE, b"invoice v1", name="invoice.txt")
        self.store.create(TAXES, b"taxes v1", name="taxes.txt")
        self.service = self.b.issue_root("service", ops={"read", "derive"}, objects={INVOICE},
                                         expires_in=3600)

    def open(self):
        self.store = getattr(self, "store", None) or VersionedStore()
        self.b = Broker(self.store, FakeReceiver(), self.clock, Journal(),
                        vulnerabilities=self.vulns, db_path=self.path)
        for peer in ("service", "worker"):
            self.b.register_peer(peer)

    def restart(self):
        self.b.db.close()
        self.open()

    def invite(self, name="helper", **kw):
        args = dict(name=name, ops={"read"}, objects={INVOICE}, expires_in=600)
        args.update(kw)
        return self.b.invite("service", self.service, **args)


@pytest.fixture
def make(tmp_path):
    return lambda vulns=(): Desk(tmp_path / "broker.db", vulns)


@pytest.fixture
def d(make):
    return make()


def test_an_invited_agent_enrolls_and_works(d):
    inv = d.invite()
    got = d.b.redeem_invite(inv["code"], KEY)
    assert got["peer"] == "helper" and got["ops"] == ["read"]
    assert d.b.read("helper", got["handle"], INVOICE) == (1, b"invoice v1")
    assert d.b.session_keys("helper") == [(None, KEY)]
    # The agent is a delegate of the service: its holder can revoke it.
    d.b.revoke("service", got["handle"])
    assert denied(d.b.read, "helper", got["handle"], INVOICE) == "revoked"


@pytest.mark.parametrize("vulns, blocked", [((), True), (("invite_reusable",), False)],
                         ids=["real", "invite_reusable"])
def test_a_code_works_once(make, vulns, blocked):
    """Someone who saw the code (in a process list, say) tries it after the agent did."""
    d = make(vulns)
    code = d.invite()["code"]
    d.b.redeem_invite(code, KEY)
    if blocked:
        assert denied(d.b.redeem_invite, code, OTHER_KEY) == "invite_closed"
        assert d.b.session_keys("helper") == [(None, KEY)]
    else:
        d.b.redeem_invite(code, OTHER_KEY)
        assert d.b.session_keys("helper") == [(None, OTHER_KEY)]  # the helper is now theirs


@pytest.mark.parametrize("vulns, blocked", [((), True), (("invite_claims_names",), False)],
                         ids=["real", "invite_claims_names"])
def test_an_invitation_cant_name_an_existing_peer(make, vulns, blocked):
    """A leaked handle is bound to its holder; an invitation must not let someone become it."""
    d = make(vulns)
    leaked = d.b.derive("service", d.service, for_peer="worker", ops={"read"}, objects={INVOICE},
                        expires_in=600)
    if blocked:
        assert denied(d.invite, name="worker") == "name_taken"
    else:
        code = d.invite(name="worker")["code"]
        d.b.redeem_invite(code, OTHER_KEY)  # an outsider now speaks as "worker"...
        assert d.b.read("worker", leaked, INVOICE) == (1, b"invoice v1")  # ...with its handle


@pytest.mark.parametrize("vulns, blocked", [((), True), (("invite_wider",), False)],
                         ids=["real", "invite_wider"])
def test_an_invitation_is_no_wider_than_the_inviter(make, vulns, blocked):
    d = make(vulns)
    if blocked:
        assert denied(d.invite, objects={TAXES}) == "not_narrower"
        assert denied(d.invite, ops={"read", "write"}) == "not_narrower"
        assert denied(d.invite, expires_in=7200) == "not_narrower"
    else:
        got = d.b.redeem_invite(d.invite(objects={TAXES})["code"], KEY)
        assert d.b.read("helper", got["handle"], TAXES) == (1, b"taxes v1")


def test_names_already_in_use_are_refused(d):
    d.b.register_human("matt")
    d.b.register_session("remote-agent", KEY)
    d.invite(name="pending-one")
    for name in ("service", "worker", "matt", "remote-agent", "pending-one"):
        assert denied(d.invite, name=name) == "name_taken", name
    assert denied(d.invite, name="has spaces") == "schema"


def test_a_name_taken_after_the_invitation_is_refused_at_enrollment(d):
    code = d.invite()["code"]
    d.b.register_session("helper", OTHER_KEY)  # someone registered it meanwhile
    assert denied(d.b.redeem_invite, code, KEY) == "name_taken"


def test_an_invitation_expires(d):
    code = d.invite(invite_seconds=60)["code"]
    d.clock.advance(61)
    assert denied(d.b.redeem_invite, code, KEY) == "invite_expired"
    assert denied(d.invite, invite_seconds=7200) == "schema"  # at most an hour


def test_an_invitation_can_be_withdrawn(d):
    inv = d.invite()
    assert d.b.invite_cancel("service", d.service, inv["invite"])["status"] == "cancelled"
    assert denied(d.b.redeem_invite, inv["code"], KEY) == "invite_closed"
    assert denied(d.b.invite_cancel, "service", d.service, inv["invite"]) == "invite_closed"


def test_only_the_inviter_or_above_can_withdraw(d):
    inv = d.invite()
    other = d.b.issue_root("worker", ops={"derive"}, expires_in=600)
    assert denied(d.b.invite_cancel, "worker", other, inv["invite"]) == "unknown_invite"


def test_a_revoked_inviter_cant_be_redeemed_under(d):
    code = d.invite()["code"]
    d.b.revoke_grant(d.service)
    assert denied(d.b.redeem_invite, code, KEY) == "revoked"


def test_unknown_codes_and_an_uncertain_clock(d):
    assert denied(d.b.redeem_invite, "made-up", KEY) == "unknown_invite"
    code = d.invite()["code"]
    d.clock.certain = False
    assert denied(d.b.redeem_invite, code, KEY) == "clock_uncertain"


def test_an_invitation_survives_a_restart(d):
    code = d.invite()["code"]
    d.restart()
    got = d.b.redeem_invite(code, KEY)
    d.restart()
    assert d.b.read("helper", got["handle"], INVOICE) == (1, b"invoice v1")


def test_the_agent_shares_its_inviters_budget(tmp_path):
    d = Desk(tmp_path / "b.db")
    root = d.b.issue_root("service", ops={"send", "derive"}, recipients={"acct"},
                          expires_in=3600, pools={"policy:one": 1})
    got = d.b.redeem_invite(d.b.invite("service", root, name="sender", ops={"send"},
                                       recipients={"acct"}, expires_in=600)["code"], KEY)
    assert d.b.send("sender", got["handle"], "acct", b"hi", "s-1") == "accepted"
    assert denied(d.b.send, "service", root, "acct", b"again", "s-2") == "budget_exhausted"


def test_a_deadline_must_be_in_the_future(d):
    assert denied(d.invite, expires_in=0) == "not_narrower"
    assert denied(d.b.derive, "service", d.service, for_peer="worker", ops={"read"},
                  objects={INVOICE}, expires_in=-5) == "not_narrower"


def test_codes_never_look_like_a_command_line_option(d):
    """A code starting with "-" made the agent CLI read it as an option (a 1-in-64 flake)."""
    for i in range(200):
        assert not d.invite(name=f"helper{i}")["code"].startswith("-")
