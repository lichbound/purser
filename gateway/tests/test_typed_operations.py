"""D32-C2: typed HTTP operations and spend pools.

The lab web service records what actually arrived, so each test checks the
request the gateway built, not what it said it built. Every protection runs
against the real build and the switch that removes it.
"""
import copy
import json
from urllib.parse import parse_qsl

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from harness.http_service import Service
from purser import display, operations as typed
from purser.broker import Broker, Denied
from purser.clock import VirtualClock
from purser.http_tool import HttpClient
from purser.journal import Journal
from purser.receiver import FakeReceiver
from purser.remote import root_message
from purser.store import VersionedStore


@pytest.fixture
def api():
    s = Service()
    yield s
    s.close()


def stripe(origin, **limits):
    return {"op": "stripe.invoice_item.create", "origin": origin,
            "limits": {"customers": ["cus_A"], "currency": "usd", "amount_max": 5000, **limits}}


def gemini(origin, **limits):
    return {"op": "gemini.generate", "origin": origin,
            "limits": {"models": ["gemini-x"], "max_output_tokens": 256, **limits}}


class Shop:
    def __init__(self, api, tmp_path, vulns=(), http=None):
        self.api = api
        self.key = Ed25519PrivateKey.generate()
        self.b = Broker(VersionedStore(), FakeReceiver(), VirtualClock(), Journal(),
                        db_path=tmp_path / "broker.db", vulnerabilities=vulns,
                        http_client=http or HttpClient(timeout=1.0))
        self.b.set_http_credential(api.origin, "Authorization", "Bearer sk_test_typed", True)
        for name in typed.DEFINITIONS:
            self.b.operation_origins[name].add(api.origin)  # the lab stands in for the real origins
        self.b.register_human("person", self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
        for peer in ("agent", "agent2"):
            self.b.register_peer(peer)
        self.root = self.b.issue_root("person", ops={"http", "derive"}, expires_in=600, pools={"p": 10},
                                      operations=[stripe(api.origin), gemini(api.origin)], spend={"usd": 8000})
        self.agent = self.child("agent")

    def child(self, peer, **kw):
        return self.b.derive("person", self.root, for_peer=peer, ops={"http"}, expires_in=300,
                             operations=kw.pop("operations", [stripe(self.api.origin), gemini(self.api.origin)]), **kw)

    def invoice(self, amount=1240, customer="cus_A", idem="i1", handle=None, peer="agent", **extra):
        return self.b.call(peer, handle or self.agent, op="stripe.invoice_item.create", idem=idem,
                           fields={"customer": customer, "amount": amount, **extra})


def reason(fn):
    with pytest.raises(Denied) as exc:
        fn()
    return exc.value.code, exc.value.reason


def test_the_gateway_builds_the_exact_request(api, tmp_path):
    s = Shop(api, tmp_path)
    assert s.invoice(description="Taxi to the airport")["status"] == "accepted"
    (sent,) = api.effects()
    assert (sent["method"], sent["path"]) == ("POST", "/v1/invoiceitems")
    assert sent["headers"]["content-type"] == "application/x-www-form-urlencoded"
    assert sent["headers"]["authorization"] == "Bearer sk_test_typed"  # held by the gateway
    assert parse_qsl(sent["body"].decode()) == [("amount", "1240"), ("currency", "usd"), ("customer", "cus_A"),
                                                ("description", "Taxi to the airport")]
    record = next(e for e in s.b.journal.entries if e["kind"] == "send")
    assert record["call"] == {"op": "stripe.invoice_item.create", "origin": api.origin,
                              "fields": {"customer": "cus_A", "amount": 1240, "currency": "usd",
                                         "description": "Taxi to the airport"}}
    for bad in ({"metadata[x]": "y"}, {"currency": "eur"}, {"description": "a\r\nb"}):
        assert reason(lambda: s.invoice(idem="i2", **bad))[0] in ("malformed", "denied")
    assert reason(lambda: s.b.call("agent", s.agent, op="stripe.refund", fields={}, idem="i3")) == (
        "denied", "out_of_scope")
    assert len(api.effects()) == 1


@pytest.mark.parametrize("vulns", [(), ("typed_unchecked_limits",)])
def test_limits_bound_each_call(api, tmp_path, vulns):
    s = Shop(api, tmp_path, vulns)
    over = lambda: s.invoice(amount=5001, idem="o1")
    stranger = lambda: s.invoice(customer="cus_B", idem="o2")
    big_model = lambda: s.b.call("agent", s.agent, op="gemini.generate", idem="o3",
                                 fields={"model": "gemini-pro-max", "contents": [{"role": "user"}]})
    if vulns:
        assert over()["status"] == stranger()["status"] == big_model()["status"] == "accepted"
        assert len(api.effects()) == 3
        return
    assert reason(over) == ("denied", "over_limit")
    assert reason(stranger) == ("denied", "out_of_scope")
    assert reason(big_model) == ("denied", "out_of_scope")
    assert api.effects() == []


def test_the_gateway_caps_model_output(api, tmp_path):
    s = Shop(api, tmp_path)
    call = lambda idem, **f: s.b.call("agent", s.agent, op="gemini.generate", idem=idem,
                                      fields={"model": "gemini-x", "contents": [{"role": "user", "parts": [{"text": "hi"}]}], **f})
    assert call("g1")["status"] == "accepted"
    assert call("g2", max_output_tokens=64, temperature=0.2)["status"] == "accepted"
    first, second = (json.loads(e["body"]) for e in api.effects())
    assert api.effects()[0]["path"] == "/v1beta/models/gemini-x:generateContent"
    assert first["generationConfig"] == {"maxOutputTokens": 256}  # the grant's ceiling by default
    assert second["generationConfig"] == {"maxOutputTokens": 64, "temperature": 0.2}
    assert reason(lambda: call("g3", max_output_tokens=257)) == ("denied", "over_limit")
    assert reason(lambda: call("g4", generationConfig={"maxOutputTokens": 9999}))[0] == "malformed"


@pytest.mark.parametrize("vulns", [(), ("spend_unreserved",)])
def test_a_spend_pool_bounds_the_total(api, tmp_path, vulns):
    s = Shop(api, tmp_path, vulns)
    assert s.invoice(amount=5000, idem="s1")["status"] == "accepted"
    assert s.b.describe("agent", s.agent)["spend_left"] == ({"usd": 8000} if vulns else {"usd": 3000})
    second = lambda: s.invoice(amount=4000, idem="s2")
    if vulns:
        assert second()["status"] == "accepted"
    else:
        assert reason(second) == ("denied", "budget_exhausted")
        assert s.invoice(amount=3000, idem="s3")["status"] == "accepted"  # exactly what's left
        assert len(api.effects()) == 2


@pytest.mark.parametrize("vulns", [(), ("spend_unshared",)])
def test_a_spend_pool_is_shared_down_the_tree(api, tmp_path, vulns):
    s = Shop(api, tmp_path, vulns)
    other = s.child("agent2")
    assert s.invoice(amount=5000, idem="t1")["status"] == "accepted"
    attempt = lambda: s.invoice(amount=4000, idem="t2", handle=other, peer="agent2")
    if vulns:
        assert attempt()["status"] == "accepted"
    else:
        assert reason(attempt) == ("denied", "budget_exhausted")


@pytest.mark.parametrize("vulns", [(), ("typed_widen_derive",)])
def test_a_delegate_gets_no_wider_operation(api, tmp_path, vulns):
    s = Shop(api, tmp_path, vulns)
    wider = [lambda: s.child("agent2", operations=[stripe(api.origin, amount_max=9000)]),
             lambda: s.child("agent2", operations=[stripe(api.origin, customers=["cus_A", "cus_B"])]),
             lambda: s.child("agent2", operations=[gemini(api.origin, max_output_tokens=1024)]),
             lambda: s.child("agent2", operations=[stripe("https://api.stripe.com")])]  # an origin the parent lacks
    for attempt in wider:
        if vulns:
            assert attempt()
        else:
            assert reason(attempt) == ("denied", "not_narrower")
    narrow = s.child("agent2", operations=[stripe(api.origin, amount_max=100)])
    assert reason(lambda: s.invoice(amount=101, idem="n1", handle=narrow, peer="agent2")) == ("denied", "over_limit")
    assert s.b.describe("agent2", narrow)["operations"] == [stripe(api.origin, amount_max=100)]


def test_an_uncertain_call_keeps_its_money_reserved(api, tmp_path):
    class Lost:
        """An HTTP client whose reply never arrives: the effect may have happened."""
        effect_seconds = 1.0
        calls = 0

        def send(self, req, credential, key):
            Lost.calls += 1

            def wait():
                raise TimeoutError("no reply")
            return wait

    s = Shop(api, tmp_path, http=Lost())
    assert s.invoice(amount=5000, idem="u1")["status"] == "uncertain"
    assert s.b.describe("agent", s.agent)["spend_left"] == {"usd": 3000}  # held, never refunded on a guess
    assert s.invoice(amount=5000, idem="u1")["status"] == "uncertain" and Lost.calls == 1  # never resent


@pytest.mark.parametrize("vulns", [(), ("typed_raw_alongside",)])
def test_a_signed_root_grants_the_typed_operation_not_raw_access(api, tmp_path, vulns):
    s = Shop(api, tmp_path, vulns)
    s.b.register_peer("client")
    s.b.root_requests.caps = {"ops": ["http"], "max_seconds": 3600, "budgets": {"http": 5}, "spend": {"usd": 10000},
                              "envelopes": {"person": {"endpoints": [f"POST {api.origin}/v1/"]}}}
    base = {"ops": ["http"], "budget": 3, "expires_in": 600}

    def sign(scope, idem):
        rid = s.b.root_requests.request("client", "person", scope, idem)["request"]
        value = s.b.root_requests.row("person", rid, person=True)
        digest = display.digest(value["display"])
        s.b.root_requests.decide("person", rid, True, digest,
                                 s.key.sign(root_message(rid, value["fingerprint"], digest, True)))
        return s.b.root_requests.status("client", rid)["handle"], value["display"]

    raw = lambda: sign({**base, "endpoints": [f"POST {api.origin}/v1/invoiceitems"]}, "raw")
    if vulns:
        assert raw()[0]
    else:
        assert reason(raw) == ("denied", "typed_operation_required")
    handle, shown = sign({**base, "operations": [stripe(api.origin)], "spend": {"usd": 6000}}, "typed")
    assert f"operation: create Stripe invoice items at {api.origin} for cus_A, USD only, at most 5000 minor units each" in shown
    assert "spend: 6000 USD minor units in all, shared with every delegate" in shown
    assert s.b.call("client", handle, op="stripe.invoice_item.create", idem="c1",
                    fields={"customer": "cus_A", "amount": 4000})["status"] == "accepted"
    assert reason(lambda: s.b.call("client", handle, op="stripe.invoice_item.create", idem="c2",
                                   fields={"customer": "cus_A", "amount": 4000})) == ("denied", "budget_exhausted")
    assert reason(lambda: sign({**base, "operations": [stripe(api.origin)], "spend": {"usd": 20000}}, "big")) == (
        "denied", "root_cap_exceeded")
    assert reason(lambda: sign({**base, "operations": [gemini(api.origin)]}, "outside")) == (
        "denied", "out_of_scope")  # the envelope covers /v1/ only
    s.b.root_requests.caps["envelopes"]["person"]["endpoints"] = [f"POST {api.origin}/v2/"]
    assert reason(lambda: s.b.call("client", handle, op="stripe.invoice_item.create", idem="c3",
                                   fields={"customer": "cus_A", "amount": 100})) == ("denied", "out_of_scope")


def test_definitions_validate_limits_and_occupy_their_endpoints():
    origins = lambda name: {"https://api.stripe.com"} if name.startswith("stripe") else {
        "https://generativelanguage.googleapis.com"}
    for bad in ({"customers": [], "currency": "usd", "amount_max": 1},
                {"customers": ["cus_A"], "currency": "USD", "amount_max": 1},
                {"customers": ["cus_A"], "currency": "usd", "amount_max": 0},
                {"customers": ["not-a-customer"], "currency": "usd", "amount_max": 1}):
        with pytest.raises(typed.OpError):
            typed.canonical_entry({"op": "stripe.invoice_item.create", "origin": "https://api.stripe.com",
                                   "limits": bad}, origins)
    with pytest.raises(typed.OpError, match="bad_origin"):
        typed.canonical_entry(stripe("https://evil.example"), origins)
    assert typed.occupies("POST https://api.stripe.com/v1/invoiceitems", origins) == "stripe.invoice_item.create"
    assert typed.occupies("POST https://api.stripe.com/", origins) == "stripe.invoice_item.create"
    assert typed.occupies("POST https://api.stripe.com/v1/customers", origins) is None
    assert typed.occupies("GET https://api.stripe.com/v1/invoiceitems", origins) is None
    assert typed.occupies("POST https://generativelanguage.googleapis.com/v1beta/models/x:generateContent",
                          origins) == "gemini.generate"
    with pytest.raises(typed.OpError):
        typed.canonical_entries([stripe("https://api.stripe.com")] * 2, origins)  # one entry per op and origin
