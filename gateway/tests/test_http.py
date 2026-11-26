"""The HTTP tool: endpoints in grants, credentials the agent never sees, and the effect path.

A local web service records every request that reached it, so each test
checks what the gateway really sent, not what it said it sent.
"""

import base64
import time
import json

import pytest

from harness.http_service import Service
from purser import display, http_tool
from purser.broker import Broker, Denied
from purser.clock import VirtualClock
from purser.http_tool import HttpClient, HttpError, parse_endpoint, parse_request
from purser.journal import Journal
from purser.receiver import FakeReceiver
from purser.remote import approval_message
from purser.store import VersionedStore
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

TOKEN = "Bearer sk_live_9f8e7d6c5b4a"


def denied(fn, *a, **kw):
    with pytest.raises(Denied) as exc:
        fn(*a, **kw)
    return exc.value.reason


@pytest.fixture
def api():
    s = Service()
    yield s
    s.close()


@pytest.fixture
def evil():
    s = Service()
    yield s
    s.close()


class Shop:
    """A person who lets a billing agent create invoices through an API, and nothing else."""

    def __init__(self, api, vulns=(), timeout=1.0, idempotent=False):
        self.api, self.clock = api, VirtualClock()
        self.b = Broker(VersionedStore(), FakeReceiver(), self.clock, Journal(),
                        vulnerabilities=vulns,
                        http_client=HttpClient(timeout=timeout,
                                               follow_redirects="follow_redirects" in vulns))
        self.b.set_http_credential(api.origin, "Authorization", TOKEN, idempotent)
        self.key = Ed25519PrivateKey.generate()
        self.b.register_human("person", self.key.public_key().public_bytes(Encoding.Raw,
                                                                          PublicFormat.Raw))
        self.b.register_peer("agent")
        o = api.origin
        self.person = self.b.issue_root(
            "person", ops={"http", "derive"}, expires_in=3600, pools={"policy:api": 5},
            endpoints={f"POST {o}/v1/invoices", f"GET {o}/v1/", f"POST {o}/echo-auth",
                       f"POST {o}/redirect", f"POST {o}/slow", f"DELETE {o}/v1/invoices"})
        self.agent = self.b.derive("person", self.person, for_peer="agent", ops={"http"},
                                   expires_in=600,
                                   endpoints={f"POST {o}/v1/invoices", f"GET {o}/v1/",
                                              f"POST {o}/echo-auth", f"POST {o}/redirect",
                                              f"POST {o}/slow"})

    def call(self, path, method="POST", idem="op-1", body=b'{"amount": 1240}', **kw):
        return self.b.http_send("agent", self.agent, method=method, url=self.api.origin + path,
                                headers=kw.pop("headers", {"content-type": "application/json"}),
                                body=body, idem=idem, **kw)


def body_of(result):
    return base64.b64decode(result["response"]["body"])


# ---- the basic path ----------------------------------------------------------------

def test_the_gateway_makes_the_request_with_the_credential(api):
    shop = Shop(api)
    r = shop.call("/v1/invoices")
    assert r["status"] == "accepted" and r["response"]["status"] == 200
    assert json.loads(body_of(r))["path"] == "/v1/invoices"
    [got] = api.log
    assert got["headers"]["authorization"] == TOKEN  # the service got the credential...
    assert got["idem"].endswith("-" + r["decision"])  # ...and an idempotency key, from the decision


def test_the_agent_never_sees_the_credential(api):
    shop = Shop(api)
    r = shop.call("/echo-auth", idem="e-1")
    assert TOKEN.encode() not in body_of(r) and b"sk_live" not in body_of(r)
    assert b"[redacted]" in body_of(r)


def test_the_agent_cant_supply_credentials_or_other_headers(api):
    shop = Shop(api)
    for headers in ({"Authorization": "Bearer mine"}, {"Host": "elsewhere"},
                    {"X-Api-Key": "k"}, {"Cookie": "a=b"}):
        assert denied(shop.call, "/v1/invoices", headers=headers) == "header_not_allowed"
    assert denied(shop.call, "/v1/invoices",
                  headers={"Content-Type": "text/plain\r\nX-Evil: 1"}) == "header_injection"
    assert api.log == []


def test_a_repeated_operation_id_returns_the_first_response(api):
    shop = Shop(api)
    first = shop.call("/v1/invoices", idem="same")
    again = shop.call("/v1/invoices", idem="same")
    assert again == first and len(api.log) == 1
    assert denied(shop.call, "/v1/invoices", idem="same", body=b"{}") == "replay_mismatch"


def test_each_request_spends_the_shared_budget(api):
    shop = Shop(api)
    for i in range(5):
        assert shop.call("/v1/invoices", idem=f"op-{i}")["status"] == "accepted"
    assert denied(shop.call, "/v1/invoices", idem="op-5") == "budget_exhausted"
    assert len(api.log) == 5


# ---- scope -----------------------------------------------------------------------

@pytest.mark.parametrize("path, method", [
    ("/v1/invoices-admin", "POST"),       # a look-alike prefix
    ("/v1/customers", "POST"),            # another resource
    ("/v1/invoices", "DELETE"),           # another method (the person has it; the agent doesn't)
    ("/admin", "GET"),                    # outside GET /v1/
])
def test_requests_outside_the_endpoints_are_refused(api, path, method):
    shop = Shop(api)
    assert denied(shop.call, path, method=method) == "out_of_scope"
    assert api.log == []


@pytest.mark.parametrize("path", [
    "/v1/invoices/../../admin", "/v1/invoices/./x", "/v1/invoices//x",
    "/v1/invoices/%2e%2e/admin", "/v1/invoices%2Fadmin", "/v1/invoices/%5cadmin",
])
@pytest.mark.parametrize("vulns, blocked", [((), True), (("loose_paths",), False)],
                         ids=["real", "loose_paths"])
def test_path_tricks_are_refused(api, path, vulns, blocked):
    shop = Shop(api, vulns)
    if blocked:
        assert denied(shop.call, path) in ("bad_path", "bad_url")
        assert api.log == []
    else:
        assert shop.call(path)["status"] == "accepted"
        assert api.log[0]["headers"]["authorization"] == TOKEN  # a credential, off its path


def test_urls_are_parsed_strictly(api):
    shop = Shop(api)
    o = api.origin
    for url in (o.replace("http://", "http://user:pw@") + "/v1/invoices",
                o + "/v1/invoices#frag", o + "/v1/invoices\\x", "ftp://127.0.0.1/v1/invoices",
                "http://example.com/v1/invoices"):
        with pytest.raises(Denied):
            shop.b.http_send("agent", shop.agent, method="POST", url=url, headers={},
                             body=b"", idem="u")
    assert api.log == []


def test_plain_http_only_to_loopback():
    with pytest.raises(HttpError, match="plaintext_not_loopback"):
        parse_endpoint("POST http://api.example.com/v1/")
    assert parse_endpoint("POST https://api.example.com/v1/").origin == "https://api.example.com"


def test_endpoint_narrowing(api):
    shop = Shop(api)
    o = api.origin
    assert shop.b.derive("person", shop.person, for_peer="agent", ops={"http"},
                         endpoints={f"POST {o}/v1/invoices/drafts"}, expires_in=60)
    for wider in (f"POST {o}/v1/", f"PUT {o}/v1/invoices", f"POST {o}/v1/invoices-x",
                  "POST https://elsewhere.example/v1/invoices", "not an endpoint"):
        assert denied(shop.b.derive, "person", shop.person, for_peer="agent", ops={"http"},
                      endpoints={wider}, expires_in=60) == "not_narrower", wider


# ---- redirects and leaks --------------------------------------------------------------

@pytest.mark.parametrize("vulns, leaked", [((), False), (("follow_redirects",), True)],
                         ids=["real", "follow_redirects"])
def test_a_redirect_isnt_followed_with_the_credential(api, evil, vulns, leaked):
    api.redirect_to = evil.origin + "/collect"
    shop = Shop(api, vulns)
    r = shop.call("/redirect", idem="r-1")
    assert any(e["headers"].get("authorization") == TOKEN for e in evil.log) == leaked
    if not leaked:
        assert r["response"]["status"] == 302  # the agent sees the redirect, nothing more
        assert r["response"]["headers"]["location"] == evil.origin + "/collect"


@pytest.mark.parametrize("vulns, leaked", [((), False), (("leak_credentials",), True)],
                         ids=["real", "leak_credentials"])
def test_redaction_is_what_keeps_the_credential_from_the_agent(api, vulns, leaked):
    shop = Shop(api, vulns)
    assert (b"sk_live_9f8e7d6c5b4a" in body_of(shop.call("/echo-auth", idem="e-1"))) == leaked


# ---- outcomes ----------------------------------------------------------------------

def test_a_refused_connection_is_a_failure_and_costs_nothing(api):
    shop = Shop(api)
    port = api.port
    api.close()
    r = shop.b.http_send("agent", shop.agent, method="POST",
                         url=f"http://127.0.0.1:{port}/v1/invoices", headers={}, body=b"",
                         idem="dead")
    assert (r["status"], r["response"]) == ("failed", None)
    assert shop.b.pool("policy:api").reserved == 0 and shop.b.pool("policy:api").spent == 0


def test_no_answer_is_uncertain_and_keeps_the_budget(api):
    api.slow_seconds = 1.5
    shop = Shop(api, timeout=0.5)
    r = shop.call("/slow", idem="s-1")
    assert (r["status"], r["response"]) == ("uncertain", None)
    assert shop.b.pool("policy:api").reserved == 1
    assert len(api.log) == 1  # it did arrive


@pytest.mark.parametrize("idempotent", [True, False], ids=["honors-keys", "doesnt"])
@pytest.mark.realtime
def test_reconciling_resends_only_where_the_key_is_honored(api, idempotent):
    api.slow_seconds = 1.0
    shop = Shop(api, timeout=0.3, idempotent=idempotent)
    assert shop.call("/slow", idem="s-1")["status"] == "uncertain"
    time.sleep(1.2)  # the first answer is ready now
    made = shop.b.reconcile()
    if idempotent:
        assert [m["status"] for m in made] == ["accepted"]
        assert len(api.effects()) == 1 and len(api.log) == 2  # the resend was a replay
        assert shop.call("/slow", idem="s-1")["response"]["status"] == 200
    else:
        assert made == [] and len(api.log) == 1  # never resent blindly


# ---- approvals --------------------------------------------------------------------------

def test_a_person_approves_one_request_outside_the_agents_endpoints(api):
    shop = Shop(api)
    args = {"method": "DELETE", "url": api.origin + "/v1/invoices/7", "headers": {},
            "body": b""}
    aid = shop.b.approval_request("agent", shop.agent, "http.send", args)["approval"]
    shown = shop.b.approval_show("person", shop.person, aid)
    assert shown["display"].splitlines()[2] == f"DELETE {api.origin}/v1/invoices/7"
    digest = display.digest(shown["display"])
    sig = shop.key.sign(approval_message(aid, "http.send", shown["fingerprint"], digest, True))
    shop.b.approval_decide("person", shop.person, aid, True, sig, digest)
    assert denied(shop.b.http_send, "agent", shop.agent, method="DELETE",
                  url=api.origin + "/v1/invoices/8", headers={}, body=b"", idem="d-0",
                  approval=aid) == "approval_mismatch"
    r = shop.b.http_send("agent", shop.agent, idem="d-1", approval=aid, **args)
    assert r["status"] == "accepted" and api.log[-1]["method"] == "DELETE"
    assert denied(shop.b.http_send, "agent", shop.agent, idem="d-2", approval=aid,
                  **args) == "not_approved"


def test_the_parser_alone():
    req = parse_request("POST", "http://127.0.0.1:8080/v1/x?a=1", {"Accept": "*/*"}, b"")
    assert (req.origin, req.target, req.headers) == ("http://127.0.0.1:8080", "/v1/x?a=1",
                                                      {"accept": "*/*"})
    assert http_tool.redact(b"a Bearer abcdefgh1 b abcdefgh1", "Bearer abcdefgh1") == \
        b"a [redacted] b [redacted]"


def test_a_person_cant_approve_a_request_their_own_grant_couldnt_make(api):
    shop = Shop(api)
    args = {"method": "POST", "url": api.origin + "/v1/payouts", "headers": {}, "body": b""}
    aid = shop.b.approval_request("agent", shop.agent, "http.send", args)["approval"]
    shown = shop.b.approval_show("person", shop.person, aid)
    digest = display.digest(shown["display"])
    sig = shop.key.sign(approval_message(aid, "http.send", shown["fingerprint"], digest, True))
    assert denied(shop.b.approval_decide, "person", shop.person, aid, True, sig,
                  digest) == "out_of_scope"
