"""D31(4), D31-C1: each person's recipient/endpoint envelope bounds the roots they sign.

Every protection runs against the real build and against the switch that
turns off exactly that protection. Mail goes to the in-process receiver and
HTTP to a local web service that records what actually reached it.
"""
import copy
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from harness.http_service import Service
from purser import display
from purser.broker import Broker, Denied
from purser.clock import VirtualClock
from purser.http_tool import HttpClient
from purser.journal import Journal
from purser.receiver import FakeReceiver
from purser.remote import approval_message, root_message
from purser.root_requests import limits
from purser.store import VersionedStore

ALICE, EVE = "alice@example.test", "eve@elsewhere.test"


def caps(**envelopes):
    return {"ops": ["read", "send", "http", "derive"], "max_seconds": 3600,
            "budgets": {"send": 5, "http": 5}, "envelopes": envelopes}


ENVELOPES = {"matt": {"recipients": [ALICE, "@corp.test", EVE],
                      "endpoints": ["POST https://api.example/v1/"]}}


def office(tmp_path, vulns=(), envelopes=None, http=None):
    keys = {n: Ed25519PrivateKey.generate() for n in ("matt", "carol")}
    b = Broker(VersionedStore(), FakeReceiver(), VirtualClock(), Journal(),
               db_path=tmp_path / "broker.db", vulnerabilities=vulns,
               **({"http_client": HttpClient(timeout=1.0) if http is True else http} if http else {}))
    for n, key in keys.items():
        b.register_human(n, key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    b.register_peer("client")
    b.register_peer("worker")
    b.root_requests.caps = caps(**copy.deepcopy(ENVELOPES if envelopes is None else envelopes))
    return b, keys


def tighten(b, person, **fields):
    """The operator edits a person's envelope; nothing else changes."""
    b.root_requests.caps["envelopes"][person].update(fields)


def root(b, keys, person="matt", *, recipients=(), endpoints=(), ops=("send",), requester="client", idem="r1"):
    scope = {"ops": sorted(ops), "recipients": list(recipients), "endpoints": list(endpoints),
             "budget": 5, "expires_in": 600}
    rid = b.root_requests.request(requester, person, scope, idem)["request"]
    value = b.root_requests.row(person, rid, person=True)
    digest = display.digest(value["display"])
    b.root_requests.decide(person, rid, True, digest,
                           keys[person].sign(root_message(rid, value["fingerprint"], digest, True)))
    return b.root_requests.status(requester, rid)["handle"]


def reason(fn):
    with pytest.raises(Denied) as exc:
        fn()
    return exc.value.code, exc.value.reason


def mail(b, handle, to, idem="m1", peer="client"):
    return b.mail_send(peer, handle, to=[to], subject="Notes", body="Hello", idem=idem)


@pytest.mark.parametrize("vulns", [(), ("envelope_unchecked",)])
def test_a_signed_root_names_only_what_the_envelope_allows(tmp_path, vulns):
    b, keys = office(tmp_path, vulns)
    assert root(b, keys, recipients=[ALICE, "@corp.test"], endpoints=["POST https://api.example/v1/invoices"])
    outside = [dict(recipients=["mallory@evil.test"]), dict(recipients=["@evil.test"]),
               dict(endpoints=["POST https://other.example/v1/"]), dict(endpoints=["POST https://api.example/"])]
    for n, scope in enumerate(outside):
        attempt = lambda: root(b, keys, idem=f"o{n}", ops=("send", "http"), **scope)
        if vulns:
            assert attempt()
        else:
            assert reason(attempt) == ("denied", "out_of_scope")


@pytest.mark.parametrize("vulns", [(), ("envelope_default_open",)])
def test_no_envelope_means_no_recipients_or_endpoints(tmp_path, vulns):
    b, keys = office(tmp_path, vulns)  # carol has no envelope (D31-C1)
    assert root(b, keys, "carol", ops=("read",))  # nothing external named: still allowed
    for n, scope in enumerate([dict(recipients=[ALICE]), dict(endpoints=["POST https://api.example/v1/"])]):
        attempt = lambda: root(b, keys, "carol", idem=f"c{n}", ops=("send", "http"), **scope)
        if vulns:
            assert attempt()
        else:
            assert reason(attempt) == ("denied", "out_of_scope")


@pytest.mark.parametrize("vulns", [(), ("envelope_skip_recheck",)])
def test_tightening_an_envelope_stops_a_live_root(tmp_path, vulns):
    b, keys = office(tmp_path, vulns)
    handle = root(b, keys, recipients=[ALICE])
    assert mail(b, handle, ALICE) == "accepted"
    assert b.send("client", handle, ALICE, b"plain", "p1") == "accepted"
    tighten(b, "matt", recipients=[EVE])
    if vulns:
        assert mail(b, handle, ALICE, "m2") == "accepted"
        assert b.send("client", handle, ALICE, b"plain", "p2") == "accepted"
    else:
        assert reason(lambda: mail(b, handle, ALICE, "m2")) == ("denied", "out_of_scope")
        assert reason(lambda: b.send("client", handle, ALICE, b"plain", "p2")) == ("denied", "out_of_scope")
        assert len(b.receiver.log) == 2


@pytest.mark.parametrize("vulns", [(), ("envelope_skip_recheck",)])
def test_tightening_after_the_intent_cancels_before_handoff(tmp_path, vulns):
    b, keys = office(tmp_path, vulns)
    handle = root(b, keys, recipients=[ALICE])
    b.on("send.intent", lambda _: tighten(b, "matt", recipients=[EVE]))
    if vulns:
        assert mail(b, handle, ALICE) == "accepted"
        return
    assert reason(lambda: mail(b, handle, ALICE)) == ("denied", "out_of_scope")
    assert b.receiver.log == []
    assert b.describe("client", handle)["sends_left"] == 5  # cancelled: the reservation is released


@pytest.mark.parametrize("vulns", [(), ("envelope_skip_recheck",)])
def test_tightening_stops_http_at_the_service(tmp_path, vulns):
    api = Service()
    try:
        b, keys = office(tmp_path, vulns, envelopes={"matt": {"endpoints": [f"POST {api.origin}/v1/"]}}, http=True)
        b.set_http_credential(api.origin, "Authorization", "Bearer sk_test_envelope", False)
        handle = root(b, keys, ops=("http",), endpoints=[f"POST {api.origin}/v1/invoices"])
        call = lambda idem: b.http_send("client", handle, method="POST", url=api.origin + "/v1/invoices",
                                        headers={"content-type": "application/json"}, body=b"{}", idem=idem)
        assert call("h1")["status"] == "accepted"
        tighten(b, "matt", endpoints=[f"POST {api.origin}/v2/"])
        if vulns:
            assert call("h2")["status"] == "accepted"
            assert len(api.effects()) == 2
        else:
            assert reason(lambda: call("h2")) == ("denied", "out_of_scope")
            assert len(api.effects()) == 1  # the service saw only the first
    finally:
        api.close()


@pytest.mark.parametrize("vulns", [(), ("envelope_subdomains",)])
def test_a_domain_pattern_matches_exactly_that_domain(tmp_path, vulns):
    b, keys = office(tmp_path, vulns)
    handle = root(b, keys, recipients=["@corp.test"])
    assert mail(b, handle, "anyone@corp.test") == "accepted"
    assert reason(lambda: mail(b, handle, "x@corp.test.evil", "m3")) == ("denied", "out_of_scope")
    sub = lambda: mail(b, handle, "x@mail.corp.test", "m2")
    if vulns:
        assert sub() == "accepted"
    else:
        assert reason(sub) == ("denied", "out_of_scope")
        assert len(b.receiver.log) == 1


@pytest.mark.parametrize("vulns", [(), ("envelope_public_patterns",)])
def test_a_public_provider_pattern_must_be_named_explicitly(tmp_path, vulns):
    sloppy = caps(matt={"recipients": ["@Gmail.com"]})
    if vulns:
        assert limits(sloppy, vulns)["envelopes"]["matt"]["recipients"] == ["@gmail.com"]
        b, keys = office(tmp_path, vulns, envelopes={"matt": {"recipients": ["@gmail.com"]}})
        assert root(b, keys, recipients=["@gmail.com"])
        return
    with pytest.raises(ValueError, match="public provider"):
        limits(sloppy)
    b, keys = office(tmp_path, envelopes={"matt": {"recipients": ["friend@gmail.com"],
                                                   "public_domains": ["gmail.com"]}})
    handle = root(b, keys, recipients=["@gmail.com"])  # named explicitly: allowed
    assert mail(b, handle, "stranger@gmail.com") == "accepted"


def test_an_address_in_the_envelope_never_grants_its_domain(tmp_path):
    b, keys = office(tmp_path, envelopes={"matt": {"recipients": ["friend@gmail.com", ALICE]}})
    assert reason(lambda: root(b, keys, recipients=["@gmail.com"])) == ("denied", "out_of_scope")
    assert reason(lambda: root(b, keys, recipients=["@example.test"], idem="r2")) == ("denied", "out_of_scope")


@pytest.mark.parametrize("vulns", [(), ("envelope_widen_derive",)])
def test_delegation_narrows_a_domain_to_addresses_never_back(tmp_path, vulns):
    b, keys = office(tmp_path, vulns)
    parent = root(b, keys, recipients=["@corp.test", ALICE], ops=("send", "derive"))
    narrow = b.derive("client", parent, for_peer="worker", ops={"send"}, recipients={"bob@corp.test"},
                      expires_in=300)
    assert mail(b, narrow, "bob@corp.test", peer="worker") == "accepted"
    assert reason(lambda: mail(b, narrow, "carl@corp.test", "m2", peer="worker")) == ("denied", "out_of_scope")
    uppercase = lambda: b.derive("client", parent, for_peer="worker", ops={"send"},
                                 recipients={"Bob@corp.test"}, expires_in=300)
    assert reason(uppercase) == ("denied", "not_narrower")  # one canonical spelling (D15)
    worker = b.derive("client", parent, for_peer="worker", ops={"send", "derive"}, recipients={ALICE},
                      expires_in=300)
    widen = lambda: b.derive("worker", worker, for_peer="client", ops={"send"},
                             recipients={"@example.test"}, expires_in=200)
    if vulns:
        assert widen()  # the delegate now holds a domain its parent never had
    else:
        assert reason(widen) == ("denied", "not_narrower")


@pytest.mark.parametrize("vulns", [(), ("envelope_approval_unchecked",)])
def test_an_approver_cannot_approve_outside_their_envelope(tmp_path, vulns):
    b, keys = office(tmp_path, vulns)
    matt = root(b, keys, recipients=[ALICE, EVE], ops=("send", "derive"), requester="matt")
    worker = b.derive("matt", matt, for_peer="worker", ops={"send"}, recipients={ALICE}, expires_in=300)
    aid = b.approval_request("worker", worker, "mail.send",
                             {"to": [EVE], "subject": "Report", "body": "Here it is"})["approval"]
    tighten(b, "matt", recipients=[ALICE])
    shown = b.approval_show("matt", matt, aid)
    digest = display.digest(shown["display"])
    decide = lambda: b.approval_decide("matt", matt, aid, True, keys["matt"].sign(
        approval_message(aid, shown["op"], shown["fingerprint"], digest, True)), digest)
    if vulns:
        assert decide()["status"] == "approved"
    else:
        assert reason(decide) == ("denied", "out_of_scope")
        assert b.receiver.log == []


@pytest.mark.parametrize("vulns", [(), ("envelope_operator_patterns",)])
def test_interim_operator_issuance_names_addresses_only(tmp_path, vulns):
    b, _ = office(tmp_path, vulns)
    issue = lambda: b.issue_root("client", ops={"send"}, recipients={"@corp.test"}, expires_in=300,
                                 pools={"policy:p": 1})
    if vulns:
        assert mail(b, issue(), "anyone@corp.test") == "accepted"
    else:
        with pytest.raises(ValueError, match="domain patterns"):
            issue()
    assert b.issue_root("client", ops={"send"}, recipients={ALICE}, expires_in=300)  # addresses still work


def test_the_signed_display_says_what_a_pattern_reaches(tmp_path):
    b, _ = office(tmp_path)
    rid = b.root_requests.request("client", "matt", {"ops": ["send"], "recipients": ["@Corp.test", ALICE],
                                                     "budget": 1, "expires_in": 60}, "d1")["request"]
    shown = b.root_requests.show("matt", rid)["display"]
    assert 'recipients: ["@corp.test", "alice@example.test"]' in shown
    assert "recipients @corp.test means anyone at exactly corp.test, not its subdomains" in shown
    plain = b.root_requests.request("client", "matt", {"ops": ["send"], "recipients": [ALICE],
                                                       "budget": 1, "expires_in": 60}, "d2")["request"]
    assert "means anyone" not in b.root_requests.show("matt", plain)["display"]


def test_roots_without_an_envelope_binding_keep_earlier_rules(tmp_path):
    """Roots signed before step 42 (at most 7 days) carry no binding row."""
    b, keys = office(tmp_path)
    handle = root(b, keys, recipients=[ALICE])
    b.db.execute("DELETE FROM root_envelopes")
    tighten(b, "matt", recipients=[])
    assert mail(b, handle, ALICE) == "accepted"


def test_removing_the_caps_fails_closed_for_signed_roots(tmp_path):
    b, keys = office(tmp_path)
    handle = root(b, keys, recipients=[ALICE])
    b.root_requests.caps = None
    assert reason(lambda: mail(b, handle, ALICE)) == ("denied", "out_of_scope")


@pytest.mark.parametrize("bad", [{"matt": {"recipients": ["not an address"]}},
                                 {"matt": {"recipients": ["@corp.test."]}},
                                 {"matt": {"endpoints": ["GET ftp://x/"]}},
                                 {"matt": {"surprise": []}}, {"Bad Name": {}}, ["matt"]])
def test_malformed_envelopes_never_load(bad):
    with pytest.raises(ValueError):
        limits(caps() | {"envelopes": bad})


def test_envelopes_canonicalize_and_are_optional():
    assert "envelopes" not in limits({k: v for k, v in caps().items() if k != "envelopes"})
    env = limits(caps(matt={"recipients": ["Alice@Example.test", "@CORP.test"], "public_domains": ["Gmail.com"]}))
    assert env["envelopes"]["matt"] == {"recipients": ["@corp.test", ALICE], "public_domains": ["gmail.com"],
                                        "endpoints": []}
    assert json.loads(json.dumps(env)) == env


class FirstLost(HttpClient):
    """The first request never reaches the service and its reply is lost; later ones go
    through. `on_connect` runs as a later connection opens, before anything is sent."""

    def __init__(self):
        super().__init__(timeout=1.0)
        self.lost, self.on_connect, self.later_connects = False, None, 0

    def connect(self, req):
        if self.lost:
            self.later_connects += 1
            if self.on_connect:
                self.on_connect()
        return super().connect(req)

    def transmit(self, conn, req, credential, idem):
        if not self.lost:
            self.lost = True
            conn.close()
            def wait():
                raise TimeoutError("lost before arrival")
            return wait
        return super().transmit(conn, req, credential, idem)


def lost_http_call(tmp_path, vulns, api):
    """A signed root's idempotent HTTP call that is lost before it arrives: uncertain."""
    client = FirstLost()
    b, keys = office(tmp_path, vulns, envelopes={"matt": {"endpoints": [f"POST {api.origin}/v1/"]}}, http=client)
    b.set_http_credential(api.origin, "Authorization", "Bearer sk_test_envelope", True)
    handle = root(b, keys, ops=("http",), endpoints=[f"POST {api.origin}/v1/expenses"])
    call = lambda idem: b.http_send("client", handle, method="POST", url=api.origin + "/v1/expenses",
                                    headers={"content-type": "application/json"}, body=b"{}", idem=idem)
    assert call("e1")["status"] == "uncertain"
    assert api.effects() == []
    return b, client, call


@pytest.mark.parametrize("vulns", [(), ("envelope_reconcile_unchecked",)])
def test_a_reconciliation_resend_honors_a_tightened_envelope(tmp_path, vulns):
    """Review 40–45 R1: a resend is a handoff, so the envelope is rechecked (D31-C1)."""
    api = Service()
    try:
        b, client, call = lost_http_call(tmp_path, vulns, api)
        tighten(b, "matt", endpoints=[f"POST {api.origin}/v2/"])
        assert reason(lambda: call("e2")) == ("denied", "out_of_scope")
        settled = b.reconcile()
        if vulns:
            assert [s["status"] for s in settled] == ["accepted"]
            assert len(api.effects()) == 1
        else:
            assert settled == []
            assert client.later_connects == 0  # refused before contacting anything
            assert api.effects() == []  # the effect never happened, and its budget stays held
            assert call("e1")["status"] == "uncertain"
    finally:
        api.close()


@pytest.mark.parametrize("vulns", [(), ("envelope_reconcile_unchecked",)])
def test_tightening_while_a_resend_connects_stops_it(tmp_path, vulns):
    """The envelope is checked again after connecting, just before the resend leaves."""
    api = Service()
    try:
        b, client, call = lost_http_call(tmp_path, vulns, api)
        client.on_connect = lambda: tighten(b, "matt", endpoints=[f"POST {api.origin}/v2/"])
        settled = b.reconcile()
        if vulns:
            assert [s["status"] for s in settled] == ["accepted"]
            assert len(api.effects()) == 1
        else:
            assert settled == [] and api.effects() == []
    finally:
        api.close()


def test_an_untightened_envelope_lets_the_resend_settle(tmp_path):
    api = Service()
    try:
        b, _, call = lost_http_call(tmp_path, (), api)
        assert [s["status"] for s in b.reconcile()] == ["accepted"]
        assert len(api.effects()) == 1
        assert call("e1")["status"] == "accepted"
    finally:
        api.close()
