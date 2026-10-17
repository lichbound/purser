"""Review 65's five findings, each as an attack on the real build and its vulnerable control.

1. Reconciliation resent an uncertain HTTP effect without live authority (D24).
2. Authority could lapse while connecting, after the final check.
3. A response was redacted with the origin's credential now, not the one sent.
4. A body was cut at the limit before redaction, leaving a credential's first part.
5. Two reconcilers could settle one reservation twice.
"""

import base64
import threading

import pytest

from purser import display, http_tool
from purser.broker import Denied
from purser.receiver import LostAck
from purser.remote import approval_message
from test_http import TOKEN, Shop, api  # noqa: F401  (api is a fixture)
from test_smtp import office, send, server  # noqa: F401  (server is a fixture)


class Canned:
    """An HTTP client with only send(), answering through `answer(cred)` (one phase)."""

    def __init__(self, answer):
        self.answer = answer

    def send(self, req, cred, did):
        return lambda: self.answer(cred)


def lost(cred):
    raise LostAck("the reply never came")


def body_of(result):
    return base64.b64decode(result["response"]["body"])


# ---- 4: redact, then truncate -------------------------------------------------------

@pytest.mark.parametrize("vulns", [(), ("truncate_then_redact",)])
def test_a_credential_across_the_size_limit_is_redacted_whole(api, vulns):
    shop = Shop(api, vulns=vulns)
    token = TOKEN.split()[1]
    edge = b"x" * (http_tool.MAX_RESPONSE - 6) + token.encode()  # straddles the limit
    shop.b.http = Canned(lambda cred: {"status": 200, "headers": {}, "body": edge})
    shown = body_of(shop.call("/v1/invoices"))
    leaked = token[:6].encode() in shown
    assert leaked == bool(vulns)
    assert len(shown) <= http_tool.MAX_RESPONSE


# ---- 3: redact with the credential sent ---------------------------------------------

@pytest.mark.parametrize("vulns", [(), ("redact_current_credential",)])
def test_replacing_the_credential_mid_request_doesnt_expose_the_old_one(api, vulns):
    shop = Shop(api, vulns=vulns)

    def echo_after_rotation(cred):
        shop.b.set_http_credential(api.origin, "Authorization", "Bearer sk_live_NEWNEWNEWNEW")
        return {"status": 200, "headers": {}, "body": f"you sent {cred.value}".encode()}

    shop.b.http = Canned(echo_after_rotation)
    shown = body_of(shop.call("/echo-auth"))
    assert (TOKEN.split()[1].encode() in shown) == bool(vulns)


# ---- 5: one settlement per reservation ----------------------------------------------

@pytest.mark.parametrize("vulns", [(), ("settle_twice",)])
def test_two_reconcilers_settle_one_uncertain_request_once(api, vulns):
    shop = Shop(api, vulns=vulns, idempotent=True)
    shop.b.http = Canned(lost)
    assert shop.call("/v1/invoices")["status"] == "uncertain"
    together = threading.Barrier(2)

    def both_get_there(cred):
        together.wait(timeout=5)
        return {"status": 200, "headers": {}, "body": b"{}"}

    shop.b.http = Canned(both_get_there)
    errors = []

    def reconcile():
        try:
            shop.b.reconcile()
        except Exception as e:
            errors.append(e)

    threads = [threading.Thread(target=reconcile) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)
    pool = shop.b.pool("policy:api")
    assert errors == []
    answers = [e for e in shop.b.journal.entries if e.get("kind") == "http_answer"]
    if vulns:
        assert (pool.reserved, pool.spent) == (-1, 2)
    else:
        assert (pool.reserved, pool.spent) == (0, 1)
        assert len(answers) == 1  # the later reconciler doesn't record a second answer either


def test_settling_checks_the_state_it_expects_in_the_same_transaction(api):
    shop = Shop(api)
    shop.b.http = Canned(lost)
    did = shop.call("/v1/invoices")["decision"]
    assert shop.b._resolve_send(did, ["policy:api"], "accepted", expect="uncertain")
    assert not shop.b._resolve_send(did, ["policy:api"], "accepted", expect="uncertain")
    pool = shop.b.pool("policy:api")
    assert (pool.reserved, pool.spent) == (0, 1)


# ---- 1: no resend without live authority (D24) --------------------------------------

@pytest.mark.parametrize("vulns", [(), ("reconcile_unauthorized",)])
@pytest.mark.parametrize("lapse", ["revoked", "expired"])
def test_reconciliation_doesnt_send_for_authority_that_ended(api, vulns, lapse):
    shop = Shop(api, vulns=vulns, idempotent=True)
    real = shop.b.http
    shop.b.http = Canned(lost)  # the original never reached the service
    assert shop.call("/v1/invoices")["status"] == "uncertain"
    if lapse == "revoked":
        shop.b.revoke_grant(shop.agent)
    else:
        shop.clock.advance(601)
    shop.b.http = real
    made = shop.b.reconcile()
    pool = shop.b.pool("policy:api")
    if vulns:  # the "recovery" is the first time the invoice is created
        assert len(api.log) == 1 and made
    else:
        assert api.log == [] and made == []
        assert (pool.reserved, pool.spent) == (1, 0)  # still uncertain, still held


def test_an_approved_request_isnt_resent_once_the_requester_is_revoked(api):
    # D24 covers every grant the original handoff needed: the approver's and the requester's.
    shop = Shop(api, idempotent=True)
    args = {"method": "DELETE", "url": api.origin + "/v1/invoices/7", "headers": {}, "body": b""}
    aid = shop.b.approval_request("agent", shop.agent, "http.send", args)["approval"]
    shown = shop.b.approval_show("person", shop.person, aid)
    digest = display.digest(shown["display"])
    sig = shop.key.sign(approval_message(aid, "http.send", shown["fingerprint"], digest, True))
    shop.b.approval_decide("person", shop.person, aid, True, sig, digest)
    real = shop.b.http
    shop.b.http = Canned(lost)
    assert shop.b.http_send("agent", shop.agent, idem="d-1", approval=aid, **args)["status"] == "uncertain"
    shop.b.revoke_grant(shop.agent)  # the person's own grant is still live
    shop.b.http = real
    assert shop.b.reconcile() == [] and api.log == []


def test_reconciliation_still_resends_while_authority_is_live(api):
    shop = Shop(api, idempotent=True)
    real = shop.b.http
    shop.b.http = Canned(lost)
    shop.call("/v1/invoices")
    shop.b.http = real
    assert [m["status"] for m in shop.b.reconcile()] == ["accepted"]
    assert len(api.log) == 1 and shop.b.pool("policy:api").spent == 1


# ---- 2: the final check comes after connecting --------------------------------------

@pytest.mark.parametrize("vulns", [(), ("check_before_connect",)])
def test_authority_that_lapses_while_connecting_sends_nothing(api, vulns):
    shop = Shop(api, vulns=vulns)
    connect = shop.b.http._connect
    opened = []

    def slow_connect(req):
        conn = connect(req)
        opened.append(conn)
        shop.clock.advance(601)  # the agent's grant lasted 600 s
        return conn

    shop.b.http._connect = slow_connect
    if vulns:
        assert shop.call("/v1/invoices")["status"] == "accepted" and len(api.log) == 1
    else:
        with pytest.raises(Denied, match="expired"):
            shop.call("/v1/invoices")
        assert api.log == []
        pool = shop.b.pool("policy:api")
        assert (pool.reserved, pool.spent) == (0, 0)
        assert opened[0].sock is None  # the denied request's connection was closed


@pytest.mark.parametrize("vulns", [(), ("check_before_connect",)])
def test_a_slow_connection_doesnt_hold_up_a_revocation(api, vulns):
    shop = Shop(api, vulns=vulns)
    connect = shop.b.http._connect
    connecting, release = threading.Event(), threading.Event()

    def stuck_connect(req):
        connecting.set()
        release.wait(timeout=10)
        return connect(req)

    shop.b.http._connect = stuck_connect
    outcome = {}

    def call():
        try:
            outcome["status"] = shop.call("/v1/invoices")["status"]
        except Denied as e:
            outcome["denied"] = e.reason

    caller = threading.Thread(target=call)
    caller.start()
    assert connecting.wait(timeout=5)
    revoker = threading.Thread(target=shop.b.revoke_grant, args=(shop.agent,))
    revoker.start()
    revoker.join(timeout=2)
    revoked_while_connecting = not revoker.is_alive()
    release.set()
    caller.join(timeout=10)
    revoker.join(timeout=10)
    if vulns:  # the revocation waited for the connection, and the request went out
        assert not revoked_while_connecting and outcome == {"status": "accepted"}
    else:
        assert revoked_while_connecting and outcome == {"denied": "revoked"}
        assert api.log == []


@pytest.mark.parametrize("vulns", [(), ("check_before_connect",)])
def test_mail_authority_that_lapses_during_login_sends_nothing(server, tmp_path, vulns):
    b, task = office(server, tmp_path)
    b.vulns = frozenset(vulns)
    stage = b.receiver.stage_mail

    def slow_login(recipients, raw, idem):
        submission = stage(recipients, raw, idem)
        connect = submission.connect

        def connect_then_lapse():
            connect()
            b.clock.advance(601)
        submission.connect = connect_then_lapse
        return submission

    b.receiver.stage_mail = slow_login
    if vulns:
        assert send(b, task) == "accepted" and len(server.messages) == 1
    else:
        with pytest.raises(Denied, match="expired"):
            send(b, task)
        assert server.messages == [] and b.pool("policy:mail").reserved == 0
