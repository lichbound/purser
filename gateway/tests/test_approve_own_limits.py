"""Step 67 (D19-C1): a one-time approval outside an agent's grant is held to what the person could sign for.

An agent connected the ordinary way holds a grant with the same scope as the root its
person signed, so approvals held to that root could never reach past the agent's grant.
Ground truth is the receiver's log, the store, and the local web service's own log.
"""
import pytest

from harness.http_service import Service
from purser import display
from purser.broker import Denied
from purser.http_tool import HttpClient
from purser.remote import approval_message, person_message
from test_root_requests import ask, decide, office

FRIEND, BOSS, EVE = "recipient@example.test", "boss@example.test", "eve@elsewhere.test"
OUTSIDE = "This is outside what you gave this agent. Approving allows it once and changes nothing else."


def reason(call):
    with pytest.raises(Denied) as e:
        call()
    return e.value.reason


def connected(tmp_path, vulns=(), recipients=(FRIEND, BOSS), endpoints=(), **scope):
    """matt's agent, connected the ordinary way: (broker, keys, agent handle, matt's root)."""
    b, keys = office(tmp_path, vulns)
    b.store.create("obj-bob", b"bob's notes")
    b.objects.assign("bob", ["obj-bob"])
    b.store.create("obj-other", b"matt's other notes")
    b.objects.assign("matt", ["obj-other"])
    b.root_requests.caps["envelopes"]["matt"] = {"recipients": list(recipients), "endpoints": list(endpoints)}
    rid = ask(b, {"ops": ["read", "send", "derive"], "objects": ["obj-notes"], "recipients": [FRIEND],
                  "budget": 2, "expires_in": 3000, **scope})
    decide(b, keys, rid)
    got = b.root_requests.status("client", rid)
    return b, keys, b._grant(got["grant"]).token, b._grant(got["root"]).token


def mail_to(*to, **more):
    return {"to": list(to), "subject": "Report", "body": "Here it is", **more}


def approve(b, keys, token, aid, person="matt"):
    shown = b.approval_show(person, token, aid)
    digest = display.digest(shown["display"])
    b.approval_decide(person, token, aid, True, keys[person].sign(
        approval_message(aid, shown["op"], shown["fingerprint"], digest, True)), digest)
    return shown["display"]


# ---- it works, once, and says what it is ------------------------------------------------------

@pytest.mark.parametrize("vulns", [(), ("approval_beyond_unsaid",)])
def test_one_email_outside_the_grant_can_be_approved_once(tmp_path, vulns):
    b, keys, agent, root = connected(tmp_path, vulns)
    assert reason(lambda: b.mail_send("client", agent, **mail_to(BOSS), idem="m0")) == "out_of_scope"
    aid = b.approval_request("client", agent, "mail.send", mail_to(BOSS))["approval"]
    text = approve(b, keys, root, aid)
    assert (OUTSIDE in text) is not bool(vulns)
    assert b.mail_send("client", agent, **mail_to(BOSS), idem="m1", approval=aid) == "accepted"
    assert len(b.receiver.log) == 1
    # Only that email, only once, and the grant is no wider.
    assert reason(lambda: b.mail_send("client", agent, **mail_to(BOSS), idem="m2", approval=aid)) == "not_approved"
    assert reason(lambda: b.mail_send("client", agent, **mail_to(BOSS), idem="m3")) == "out_of_scope"
    assert b._grant_by_token(agent).recipients == b._grant_by_token(root).recipients == {FRIEND}
    assert b.pool(b._grant_by_token(root).pools[0]).spent == 1  # paid from the same budget


def test_an_effect_inside_the_grant_keeps_its_text(tmp_path):
    b, keys, agent, root = connected(tmp_path)
    aid = b.approval_request("client", agent, "mail.send", mail_to(FRIEND))["approval"]
    assert OUTSIDE not in approve(b, keys, root, aid)


def test_the_shared_budget_still_holds(tmp_path):
    b, keys, agent, root = connected(tmp_path, budget=1)
    assert b.mail_send("client", agent, **mail_to(FRIEND), idem="m1") == "accepted"
    aid = b.approval_request("client", agent, "mail.send", mail_to(BOSS))["approval"]
    approve(b, keys, root, aid)
    assert reason(lambda: b.mail_send("client", agent, **mail_to(BOSS), idem="m2", approval=aid)) == "budget_exhausted"
    assert len(b.receiver.log) == 1


def test_a_recipient_cap_can_be_passed_for_one_email(tmp_path):
    b, keys, agent, root = connected(tmp_path, max_recipients=1)
    aid = b.approval_request("client", agent, "mail.send", mail_to(FRIEND, BOSS))["approval"]
    assert OUTSIDE in approve(b, keys, root, aid)
    assert b.mail_send("client", agent, **mail_to(FRIEND, BOSS), idem="m1", approval=aid) == "accepted"


def test_a_plain_message_works_too(tmp_path):
    b, keys, agent, root = connected(tmp_path)
    aid = b.approval_request("client", agent, "dispatch.send", {"recipient": BOSS, "body": b"hi"})["approval"]
    approve(b, keys, root, aid)
    assert b.send("client", agent, BOSS, b"hi", "s1", approval=aid) == "accepted"


# ---- a request nobody could approve is refused at once ------------------------------------------

@pytest.mark.parametrize("vulns", [(), ("approval_late_refusal",)])
def test_a_hopeless_request_never_reaches_the_person(tmp_path, vulns):
    b, _, agent, root = connected(tmp_path, vulns)
    request = lambda: b.approval_request("client", agent, "mail.send", mail_to(EVE))
    if vulns:
        request()
    else:
        assert reason(request) == "out_of_scope"
    assert bool(b.approval_pending("matt", root)) is bool(vulns)


@pytest.mark.parametrize("field", ["cc", "bcc"])
def test_every_recipient_counts(tmp_path, field):
    b, _, agent, _ = connected(tmp_path)
    request = lambda who: b.approval_request("client", agent, "mail.send", mail_to(FRIEND, **{field: [who]}))
    assert reason(lambda: request(EVE)) == "out_of_scope"
    assert request(BOSS)["approval"]


def test_a_person_with_nobody_above_them_has_nobody_to_ask(tmp_path):
    b, keys = office(tmp_path)
    rid = ask(b, {"ops": ["send"], "recipients": [FRIEND], "budget": 1, "expires_in": 600}, requester="matt")
    decide(b, keys, rid)
    own = b.root_requests.status("matt", rid)["handle"]
    assert reason(lambda: b.approval_request("matt", own, "mail.send", mail_to(FRIEND))) == "out_of_scope"


@pytest.mark.parametrize("vulns", [(), ("approval_late_refusal",)])
def test_someone_elses_document_looks_like_no_document(tmp_path, vulns):
    b, _, agent, _ = connected(tmp_path, vulns, ops=["read", "write"])
    def answer(oid):
        try:
            b.approval_request("client", agent, "obj.write", {"object": oid, "expect_version": 1, "data": b"x"})
        except Denied as e:
            return e.reason
        return "waiting"
    assert (answer("obj-bob") == answer("obj-missing")) is not bool(vulns)


def test_a_missing_operation_is_still_missing(tmp_path):
    b, _, agent, _ = connected(tmp_path)
    assert reason(lambda: b.approval_request("client", agent, "obj.write", {
        "object": "obj-notes", "expect_version": 1, "data": b"x"})) == "op_not_granted"


# ---- the person's own limits are the ceiling, at every check -------------------------------------

@pytest.mark.parametrize("vulns", [(), ("envelope_approval_unchecked",)])
def test_limits_tightened_before_the_decision_refuse_it(tmp_path, vulns):
    b, keys, agent, root = connected(tmp_path, vulns)
    aid = b.approval_request("client", agent, "mail.send", mail_to(BOSS))["approval"]
    b.root_requests.caps["envelopes"]["matt"]["recipients"] = [FRIEND]
    if vulns:
        approve(b, keys, root, aid)
    else:
        assert reason(lambda: approve(b, keys, root, aid)) == "out_of_scope"


@pytest.mark.parametrize("vulns", [(), ("envelope_skip_recheck",)])
def test_limits_tightened_after_the_decision_stop_the_send(tmp_path, vulns):
    b, keys, agent, root = connected(tmp_path, vulns)
    aid = b.approval_request("client", agent, "mail.send", mail_to(BOSS))["approval"]
    approve(b, keys, root, aid)
    b.root_requests.caps["envelopes"]["matt"]["recipients"] = [FRIEND]
    send = lambda: b.mail_send("client", agent, **mail_to(BOSS), idem="m1", approval=aid)
    if vulns:
        assert send() == "accepted"
    else:
        assert reason(send) == "out_of_scope"
    assert bool(b.receiver.log) is bool(vulns)


def change(b, agent, oid="obj-other", idem="w1", **more):
    return b.write("client", agent, oid, 1, b"new text", idem=idem, **more)


def ask_change(b, agent, oid="obj-other"):
    return b.approval_request("client", agent, "obj.write",
                              {"object": oid, "expect_version": 1, "data": b"new text"})["approval"]


@pytest.mark.parametrize("objects", [["obj-notes"], []])
def test_one_change_to_an_owned_document_outside_the_grant(tmp_path, objects):
    b, keys, agent, root = connected(tmp_path, ops=["read", "write"], objects=objects)
    assert reason(lambda: change(b, agent)) == "out_of_scope"
    aid = ask_change(b, agent)
    assert OUTSIDE in approve(b, keys, root, aid)
    assert change(b, agent, approval=aid) == 2 and b.store.latest("obj-other").data == b"new text"
    assert reason(lambda: b.read("client", agent, "obj-other")) == "out_of_scope"  # not even readable


# A root that names no documents has no recorded basis, which must not read as "no limits".
@pytest.mark.parametrize("objects", [["obj-notes"], []])
def test_someone_elses_document_cannot_be_approved(tmp_path, objects):
    b, keys, agent, root = connected(tmp_path, ["approval_late_refusal"], ops=["read", "write"], objects=objects)
    aid = ask_change(b, agent, "obj-bob")
    assert reason(lambda: approve(b, keys, root, aid)) == "out_of_scope"


def share(b, keys, level):
    spec = '{"level":"%s","object":"obj-bob","person":"matt","reshare":false}' % level
    act(b, keys, "bob", "share_object", spec)
    return b.objects_mine("matt")["received"][-1]["share"]


def act(b, keys, person, action, target):
    c = b.person_challenge(person, action, target)
    return b.person_act(person, c["nonce"], keys[person].sign(
        person_message(person, c["nonce"], action, c["target"])))


@pytest.mark.parametrize("vulns", [(), ("object_skip_commit",)])
@pytest.mark.parametrize("objects", [["obj-notes"], []])
def test_a_share_ended_after_the_decision_stops_the_change(tmp_path, objects, vulns):
    b, keys, agent, root = connected(tmp_path, vulns, ops=["read", "write"], objects=objects)
    sid = share(b, keys, "write")
    aid = ask_change(b, agent, "obj-bob")
    approve(b, keys, root, aid)
    act(b, keys, "bob", "revoke_share", sid)
    if vulns:
        assert change(b, agent, "obj-bob", approval=aid) == 2
    else:
        assert reason(lambda: change(b, agent, "obj-bob", approval=aid)) == "out_of_scope"
        assert b.store.latest("obj-bob").number == 1


def test_a_read_share_is_not_enough_to_change(tmp_path):
    b, keys, agent, _ = connected(tmp_path, ops=["read", "write"])
    share(b, keys, "read")
    assert reason(lambda: ask_change(b, agent, "obj-bob")) == "out_of_scope"


def test_a_new_share_does_not_revive_a_document_the_root_lost(tmp_path):
    """D31(3): a document the root names keeps the exact share it relied on."""
    b, keys = office(tmp_path)
    b.store.create("obj-bob", b"bob's notes")
    b.objects.assign("bob", ["obj-bob"])
    old = share(b, keys, "write")
    rid = ask(b, {"ops": ["read", "write"], "objects": ["obj-bob"], "budget": 0, "expires_in": 3000})
    decide(b, keys, rid)
    agent = b.root_requests.status("client", rid)["handle"]
    act(b, keys, "bob", "revoke_share", old)
    share(b, keys, "write")
    assert reason(lambda: ask_change(b, agent, "obj-bob")) == "out_of_scope"


# ---- only the person who signed the root --------------------------------------------------------

@pytest.mark.parametrize("vulns", [(), ("approval_beyond_delegate",)])
def test_someone_holding_authority_from_another_person_stays_inside_it(tmp_path, vulns):
    """bob holds part of matt's root; matt's limits aren't bob's to approve against."""
    b, keys = office(tmp_path, ["approval_late_refusal", *vulns])
    b.root_requests.caps["envelopes"]["matt"]["recipients"] = [FRIEND, BOSS]
    rid = ask(b, {"ops": ["send", "derive"], "recipients": [FRIEND], "budget": 2, "expires_in": 3000},
              requester="matt")
    decide(b, keys, rid)
    root = b.root_requests.status("matt", rid)["handle"]
    theirs = b.derive("matt", root, for_peer="bob", ops={"send", "derive"}, recipients={FRIEND}, expires_in=2000)
    agent = b.derive("bob", theirs, for_peer="client", ops={"send"}, recipients={FRIEND}, expires_in=1000)
    aid = b.approval_request("client", agent, "mail.send", mail_to(BOSS))["approval"]
    if vulns:
        approve(b, keys, theirs, aid, person="bob")
    else:
        assert reason(lambda: approve(b, keys, theirs, aid, person="bob")) == "out_of_scope"
        approve(b, keys, root, aid)  # matt still can


def test_a_request_goes_through_when_anyone_above_could_approve_it(tmp_path):
    b, keys = office(tmp_path)
    b.root_requests.caps["envelopes"]["matt"]["recipients"] = [FRIEND, BOSS]
    rid = ask(b, {"ops": ["send", "derive"], "recipients": [FRIEND], "budget": 2, "expires_in": 3000},
              requester="matt")
    decide(b, keys, rid)
    root = b.root_requests.status("matt", rid)["handle"]
    theirs = b.derive("matt", root, for_peer="bob", ops={"send", "derive"}, recipients={FRIEND}, expires_in=2000)
    agent = b.derive("bob", theirs, for_peer="client", ops={"send"}, recipients={FRIEND}, expires_in=1000)
    assert b.approval_request("client", agent, "mail.send", mail_to(BOSS))["approval"]  # matt could, bob couldn't


INTERIM = [  # outside the operator's root in one way each
    ("mail.send", mail_to(BOSS)), ("mail.send", mail_to(FRIEND, cc=[BOSS])), ("mail.send", mail_to(FRIEND, bcc=[BOSS])),
    ("dispatch.send", {"recipient": BOSS, "body": b"hi"}),
    ("obj.write", {"object": "obj-read", "expect_version": 1, "data": b"x"})]


@pytest.mark.parametrize("op, args", INTERIM)
def test_an_operators_interim_root_covers_only_itself(tmp_path, op, args):
    b, keys = office(tmp_path)
    b.store.create("obj-read", b"read only")
    b.root_requests.caps["envelopes"]["matt"]["recipients"] = [FRIEND, BOSS]
    root = b.issue_root("matt", ops={"send", "read", "write", "derive"}, recipients={FRIEND},
                        objects={"obj-notes", "obj-read"}, writes={"obj-notes"}, expires_in=3000, pools={"policy:p": 2})
    agent = b.derive("matt", root, for_peer="client", ops={"send", "read", "write"}, recipients={FRIEND},
                     objects={"obj-notes"}, expires_in=1000)
    aid = b.approval_request("client", agent, op, args)["approval"]
    assert reason(lambda: approve(b, keys, root, aid)) == "out_of_scope"


def test_an_email_at_the_recipient_cap_is_inside_the_grant(tmp_path):
    b, keys, agent, root = connected(tmp_path, max_recipients=1)
    aid = b.approval_request("client", agent, "mail.send", mail_to(FRIEND))["approval"]
    assert OUTSIDE not in approve(b, keys, root, aid)


def test_an_attachment_whose_share_ended_refuses_the_decision(tmp_path):
    b, keys = office(tmp_path)
    b.store.create("obj-bob", b"bob's notes")
    b.objects.assign("bob", ["obj-bob"])
    sid = share(b, keys, "read")
    rid = ask(b, {"ops": ["read", "send"], "objects": ["obj-bob"], "recipients": [FRIEND], "budget": 1,
                  "expires_in": 3000})
    decide(b, keys, rid)
    got = b.root_requests.status("client", rid)
    aid = b.approval_request("client", got["handle"], "mail.send",
                             mail_to(FRIEND, attachments=[{"object": "obj-bob"}]))["approval"]
    act(b, keys, "bob", "revoke_share", sid)
    assert reason(lambda: approve(b, keys, b._grant(got["root"]).token, aid)) == "out_of_scope"


def test_an_operators_interim_root_keeps_the_earlier_rule(tmp_path):
    b, keys = office(tmp_path)
    b.root_requests.caps["envelopes"]["matt"]["recipients"] = [FRIEND, BOSS]
    root = b.issue_root("matt", ops={"send", "derive"}, recipients={FRIEND}, expires_in=3000, pools={"policy:p": 2})
    agent = b.derive("matt", root, for_peer="client", ops={"send"}, recipients={FRIEND}, expires_in=1000)
    aid = b.approval_request("client", agent, "mail.send", mail_to(BOSS))["approval"]
    assert reason(lambda: approve(b, keys, root, aid)) == "out_of_scope"


# ---- web requests ---------------------------------------------------------------------------------

@pytest.fixture
def web():
    service = Service()
    yield service
    service.close()


def web_office(tmp_path, web, vulns=(), path="notes"):
    b, keys = office(tmp_path, vulns)
    b.http = HttpClient(timeout=2.0)
    b.set_http_credential(web.origin, "X-Api-Key", "sk-synthetic")
    b.root_requests.caps["envelopes"]["matt"]["endpoints"] = [
        f"POST {web.origin}/{path}" for path in ("notes", "echo", "v1")]
    rid = ask(b, {"ops": ["http"], "endpoints": [f"POST {web.origin}/{path}"], "budget": 3, "expires_in": 3000})
    decide(b, keys, rid)
    got = b.root_requests.status("client", rid)
    return b, keys, b._grant(got["grant"]).token, b._grant(got["root"]).token


def test_one_web_request_outside_the_grant(tmp_path, web):
    b, keys, agent, root = web_office(tmp_path, web)
    call = {"method": "POST", "url": web.origin + "/echo", "body": b"hi"}
    assert reason(lambda: b.http_send("client", agent, **call, idem="h0")) == "out_of_scope"
    aid = b.approval_request("client", agent, "http.send", call)["approval"]
    assert OUTSIDE in approve(b, keys, root, aid)
    assert b.http_send("client", agent, **call, idem="h1", approval=aid)["status"] == "accepted"
    assert [e["path"] for e in web.effects()] == ["/echo"]
    assert reason(lambda: b.approval_request("client", agent, "http.send", {
        **call, "url": web.origin + "/status/200"})) == "out_of_scope"  # outside matt's own limits


def test_raw_access_already_signed_for_can_still_be_approved(tmp_path, web):
    """An operation added later doesn't change what an earlier root says."""
    b, keys, agent, root = web_office(tmp_path, web, path="v1/invoiceitems")
    b.operation_origins["stripe.invoice_item.create"] = {web.origin}
    call = {"method": "POST", "url": web.origin + "/v1/invoiceitems", "body": b"amount=1"}
    aid = b.approval_request("client", agent, "http.send", call)["approval"]
    assert OUTSIDE not in approve(b, keys, root, aid)


@pytest.mark.parametrize("vulns", [(), ("approval_typed_raw",)])
@pytest.mark.parametrize("when", ["asking", "using"])
def test_a_typed_operations_endpoint_stays_typed(tmp_path, web, when, vulns):
    """D32-C2(2), at the request and again at use."""
    b, keys, agent, root = web_office(tmp_path, web, vulns)
    call = {"method": "POST", "url": web.origin + "/v1/invoiceitems", "body": b"amount=1"}
    cover = lambda: b.operation_origins.__setitem__("stripe.invoice_item.create", {web.origin})
    if when == "asking":
        cover()
        request = lambda: b.approval_request("client", agent, "http.send", call)
        if vulns:
            assert request()["approval"]
        else:
            assert reason(request) == "typed_operation_required"
        return
    aid = b.approval_request("client", agent, "http.send", call)["approval"]
    approve(b, keys, root, aid)
    cover()
    use = lambda: b.http_send("client", agent, **call, idem="h1", approval=aid)
    if vulns:
        assert use()["decision"]
    else:
        assert reason(use) == "typed_operation_required"
