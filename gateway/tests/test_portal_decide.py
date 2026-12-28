"""Deciding and acting from the phone (D33-C3, step 50).

The portal runs on a real HTTPS socket over an in-process broker. The phone
signs with its portal passkey; a second confirmed device (a tablet) is there
to show that only the session's own device counts. Each protection runs
against its vulnerable switch; the gateway's own checks are those of any decision.
"""

import copy
import hashlib

import pytest

from harness.portal_lab import ORIGIN, Browser, b64url, make_cert, unb64url
from harness.soft_passkey import SoftPasskey
from purser import display
from purser import portal as portal_mod
from purser.portal import Portal
from purser.remote import person_message

from test_approval import ACCT, BOSS, INVOICE, Office

CAPS = {"ops": ["read", "send", "derive"], "max_seconds": 3600, "budgets": {"send": 3},
        "envelopes": {"person": {"recipients": [ACCT], "endpoints": []}}}


@pytest.fixture(scope="module")
def cert(tmp_path_factory):
    return make_cert(tmp_path_factory.mktemp("decide-tls"))


def confirm(b, did, passkey, peer="person"):
    c = b.person_challenge(peer, "confirm_device", did)
    message = person_message(peer, c["nonce"], "confirm_device", c["target"])
    b.person_act(peer, c["nonce"], None, passkey.assert_(hashlib.sha256(message).digest()))


class Home:
    def __init__(self, cert, vulns=()):
        broker_vulns = [v for v in vulns if v not in portal_mod.VULNERABILITIES]
        self.o = Office(vulns=broker_vulns, keyless=("person",))
        self.b = self.o.broker
        self.phone = SoftPasskey(rp_id="portal.test", origin=ORIGIN)
        self.phone_id = self.b.register_human_passkey("person", self.phone.public_key_spki,
                                                      self.phone.credential_id, "portal.test", ORIGIN)
        self.tablet = SoftPasskey(rp_id="portal.test", origin=ORIGIN)
        self.tablet_id = self.b.register_human_passkey("person", self.tablet.public_key_spki,
                                                       self.tablet.credential_id, "portal.test", ORIGIN,
                                                       None, {"device": self.phone_id})
        confirm(self.b, self.tablet_id, self.phone)
        config = portal_mod.settings({"origin": ORIGIN, "cert": str(cert[0]), "key": str(cert[1]),
                                      "listen": "127.0.0.1", "port": 0})
        self.portal = Portal(self.b, config, [v for v in vulns if v in portal_mod.VULNERABILITIES]).start()
        self.cafile = cert[0]

    def tab(self, passkey=None):
        t = Browser(self.portal.port, self.cafile)
        assert t.sign_in(passkey or self.phone).status == 200
        return t


@pytest.fixture
def make(cert):
    homes = []

    def build(vulns=()):
        homes.append(Home(cert, vulns))
        return homes[-1]
    yield build
    for h in homes:
        h.portal.stop()


@pytest.fixture
def home(make):
    return make()


def decide(tab, passkey, aid, approve=True, *, shown=None, sign_approve=None, **bad):
    """What the page does: begin, check the text, sign with the passkey, finish."""
    r = tab.post("/api/decide/begin", {"id": aid, "approve": approve})
    if r.status != 200:
        return r
    c = r.json()
    digest = display.digest(shown) if shown is not None else c["display_sha256"]
    challenge = unb64url(c["challenge"])
    if sign_approve is not None:  # sign the other choice than the one sent
        other = tab.post("/api/decide/begin", {"id": aid, "approve": sign_approve}).json()
        challenge = unb64url(other["challenge"])
    a = passkey.assert_(challenge, **bad)
    return tab.post("/api/decide/finish", {"id": aid, "approve": approve, "display_sha256": digest,
                                           **{k: b64url(v) for k, v in a.items()}})


def act(tab, passkey, action, target=""):
    r = tab.post("/api/action/begin", {"action": action, "target": target})
    if r.status != 200:
        return r, None
    c = r.json()
    a = passkey.assert_(unb64url(c["challenge"]))
    return tab.post("/api/action/finish", {"nonce": c["nonce"], **{k: b64url(v) for k, v in a.items()}}), c


# ---- deciding ----------------------------------------------------------------------

def test_approving_from_the_phone_lets_the_mail_go(home):
    aid = home.o.ask(to=(BOSS,))
    tab = home.tab()
    begin = tab.post("/api/decide/begin", {"id": aid, "approve": True}).json()
    assert begin["display"] == home.o.shown(aid) and begin["credential_id"] == home.phone.credential_id
    r = decide(tab, home.phone, aid)
    assert r.json() == {"id": aid, "kind": "approval", "status": "approved"}
    assert home.o.send(aid) == "accepted"
    assert tab.get("/api/pending").json()["pending"] == []


def test_declining_from_the_phone(home):
    aid = home.o.ask(to=(BOSS,))
    assert decide(home.tab(), home.phone, aid, approve=False).json()["status"] == "declined"
    assert home.b._approval(aid)["status"] == "declined"


def test_a_session_alone_never_decides(home):
    aid = home.o.ask(to=(BOSS,))
    tab = home.tab()
    r = tab.post("/api/decide/finish", {"id": aid, "approve": True,
                                        "display_sha256": display.digest(home.o.shown(aid))})
    assert (r.status, r.json()) == (400, {"error": "malformed"})
    r = tab.post("/api/decide/finish", {"id": aid, "approve": True, "display_sha256": display.digest(home.o.shown(aid)),
                                        "client_data_json": "", "authenticator_data": "", "signature": ""})
    assert r.status == 400 and home.b._approval(aid)["status"] == "pending"


@pytest.mark.parametrize("bad", [dict(user_verified=False), dict(origin="https://attacker.example")],
                         ids=["no-verification", "other-origin"])
def test_a_weak_signature_decides_nothing(home, bad):
    aid = home.o.ask(to=(BOSS,))
    r = decide(home.tab(), home.phone, aid, **bad)
    assert r.status == 400 and home.b._approval(aid)["status"] == "pending"


def test_the_signature_binds_the_text_and_the_choice(home):
    aid = home.o.ask(to=(BOSS,))
    tab = home.tab()
    assert decide(tab, home.phone, aid, shown="Approve a harmless note.").json()["error"] in (
        "display_mismatch", "bad_signature")
    assert decide(tab, home.phone, aid, approve=True, sign_approve=False).json()["error"] == "bad_signature"
    assert home.b._approval(aid)["status"] == "pending"


def test_only_this_sessions_device_signs(make):
    for vulns, counts in (((), False), (["portal_any_device_signs"], True)):
        h = make(vulns)
        aid = h.o.ask(to=(BOSS,))
        r = decide(h.tab(h.phone), h.tablet, aid)  # signed in on the phone, signed by the tablet
        assert (r.status == 200) == counts


def test_the_page_gets_all_of_a_long_text(make):
    for vulns, whole in (((), True), (["portal_truncated_display"], False)):
        h = make(vulns)
        aid = h.o.ask(to=(BOSS,), body="A long body. " * 80)
        tab = h.tab()
        full = h.o.shown(aid)
        assert len(full) > portal_mod.DISPLAY_SHORT
        assert (tab.get(f"/api/approval?id={aid}").json()["display"] == full) == whole
        assert (tab.post("/api/decide/begin", {"id": aid, "approve": True}).json()["display"] == full) == whole


def test_another_persons_request_isnt_there(home):
    tab = home.tab()
    for path in ("/api/decide/begin",):
        assert tab.post(path, {"id": "a-unknown", "approve": True}).json() == {"error": "not_waiting"}


def test_deciding_needs_the_portals_origin_and_a_session(home):
    aid = home.o.ask(to=(BOSS,))
    tab = home.tab()
    assert tab.post("/api/decide/begin", {"id": aid, "approve": True}, origin="https://attacker.example").status == 403
    tab.token = None
    assert tab.post("/api/decide/begin", {"id": aid, "approve": True}).status == 401


def test_a_root_request_is_decided_from_the_phone(home):
    b = home.b
    b.assign_owners("person")
    b.register_peer("client")
    b.root_requests.caps = copy.deepcopy(CAPS)
    rid = b.root_requests.request("client", "person", {
        "ops": ["read", "send"], "objects": [INVOICE], "recipients": [ACCT], "budget": 1,
        "expires_in": 300}, "root-50")["request"]
    tab = home.tab()
    [item] = [p for p in tab.get("/api/pending").json()["pending"] if p["approval"] == rid]
    assert item["kind"] == "root"
    assert decide(tab, home.phone, rid).json() == {"id": rid, "kind": "root", "status": "approved"}
    assert b.root_requests.status("client", rid)["status"] == "approved"


# ---- acting ------------------------------------------------------------------------

def test_revoking_a_root_from_the_phone(home):
    tab = home.tab()
    root = tab.get("/api/grants").json()["grants"][0]["grant"]
    r, c = act(tab, home.phone, "revoke_root", root)
    assert r.status == 200 and r.json()["action"] == "revoke_root"
    assert root in c["display"]
    assert tab.get("/api/grants").json()["grants"] == []
    worker = home.b._grant_by_token(home.o.worker)
    assert home.b._lost_authority(worker) is not None  # every delegate under it ends too


def test_stop_everything_revokes_exactly_what_it_listed(make):
    for vulns, widened in (((), False), (["portal_stop_widens"], True)):
        h = make(vulns)
        tab = h.tab()
        begin = tab.post("/api/action/begin", {"action": "revoke_all_roots"}).json()
        [listed] = [g["grant"] for g in tab.get("/api/grants").json()["grants"]]
        assert listed in begin["display"] and "Only these are revoked" in begin["display"]
        late = h.b.issue_root("person", ops={"send"}, recipients={ACCT}, expires_in=3600)  # after the text
        late_gid = h.b._grant_by_token(late).gid
        a = h.phone.assert_(unb64url(begin["challenge"]))
        r = tab.post("/api/action/finish", {"nonce": begin["nonce"], **{k: b64url(v) for k, v in a.items()}})
        assert r.status == 200
        live = {g["grant"] for g in tab.get("/api/grants").json()["grants"]}
        assert listed not in live
        assert (late_gid not in live) == widened


def test_stop_everything_with_nothing_to_stop_is_refused(home):
    tab = home.tab()
    act(tab, home.phone, "revoke_root", tab.get("/api/grants").json()["grants"][0]["grant"])
    r, _ = act(tab, home.phone, "revoke_all_roots")
    assert r.json() == {"error": "unknown_root"}


def test_removing_this_device_signs_it_out(home):
    tab = home.tab()
    r, c = act(tab, home.phone, "revoke_device", home.phone_id)
    assert r.status == 200 and "last device" not in c["display"]
    assert tab.get("/api/me").status == 401


def test_removing_the_last_device_is_warned(home):
    tab = home.tab()
    act(tab, home.phone, "revoke_device", home.tablet_id)
    _, c = act(tab, home.phone, "revoke_device", home.phone_id)
    assert "This is your last device. Adding another will need recovery (72 hours)." in c["display"]


def test_cancelling_a_recovery_from_the_phone(home):
    started = home.b.begin_enrollment("person")
    tab = home.tab()
    r, _ = act(tab, home.phone, "cancel_recovery", started["recovery"])
    assert r.status == 200 and tab.get("/api/devices").json()["recoveries"] == []


def test_only_these_actions(home):
    tab = home.tab()
    for action in ("replace_key", "share_object", "nonsense"):  # pair is "Add a device" (step 55)
        r = tab.post("/api/action/begin", {"action": action, "target": ""})
        assert (r.status, r.json()) == (400, {"error": "malformed"})


def test_an_action_begun_on_one_device_finishes_only_there(home):
    phone_tab, tablet_tab = home.tab(home.phone), home.tab(home.tablet)
    c = phone_tab.post("/api/action/begin", {"action": "revoke_device", "target": home.tablet_id}).json()
    a = home.tablet.assert_(unb64url(c["challenge"]))
    r = tablet_tab.post("/api/action/finish", {"nonce": c["nonce"], **{k: b64url(v) for k, v in a.items()}})
    assert (r.status, r.json()) == (404, {"error": "unknown_action"})


def test_an_action_signed_by_the_other_device_is_refused(make):
    for vulns, counts in (((), False), (["portal_any_device_signs"], True)):
        h = make(vulns)
        tab = h.tab(h.phone)
        c = tab.post("/api/action/begin", {"action": "revoke_device", "target": h.tablet_id}).json()
        a = h.tablet.assert_(unb64url(c["challenge"]))
        r = tab.post("/api/action/finish", {"nonce": c["nonce"], **{k: b64url(v) for k, v in a.items()}})
        assert (r.status == 200) == counts


def test_declining_a_root_request_and_an_account_change(home):
    b = home.b
    b.assign_owners("person")
    b.register_peer("client")
    b.root_requests.caps = copy.deepcopy(CAPS)
    b.account_changes.enabled = True
    rid = b.root_requests.request("client", "person", {
        "ops": ["read"], "objects": [INVOICE], "budget": 1, "expires_in": 300}, "root-50d")["request"]
    change = b.account_changes.prepare_operator(
        "add", "person/api", {"kind": "http", "config": {"origin": "https://api.example"}, "header": "Authorization"},
        "Bearer synthetic-50", "change-50")["request"]
    tab = home.tab()
    assert decide(tab, home.phone, rid, approve=False).json() == {"id": rid, "kind": "root", "status": "declined"}
    assert decide(tab, home.phone, change, approve=False).json() == {
        "id": change, "kind": "account", "status": "declined"}
    assert b.root_requests.status("client", rid)["status"] == "declined"
    assert [a["name"] for a in b.accounts.views()] == []


@pytest.mark.parametrize("target", [
    lambda h: '["' + h.b._grant_by_token(h.o.person2).gid + '"]',  # another person's root
    lambda h: '["g-none"]',
    lambda h: '[]',
    lambda h: json_list([h.b._grant_by_token(h.o.person).gid, "a"], sort=False),  # not in its exact form
    lambda h: "[ " + json_list([h.b._grant_by_token(h.o.person).gid])[1:],  # the same list, spaced
], ids=["another-persons", "unknown", "empty", "unsorted", "spaced"])
def test_stop_everything_names_only_this_persons_live_roots_exactly(home, target):
    from purser.broker import Denied
    with pytest.raises(Denied) as exc:
        home.b.person_challenge("person", "revoke_all_roots", target(home))
    assert exc.value.reason == "unknown_root"


def json_list(items, sort=True):
    import json
    items = sorted(items) if sort else list(reversed(sorted(items)))
    return json.dumps(items, separators=(",", ":"))


def test_only_an_active_device_of_the_person_signs_for_a_session(home):
    message = b"purser-person-v1\nanything"
    a = home.tablet.assert_(hashlib.sha256(message).digest())
    assert home.b.portal_device_signed("person", home.tablet_id, message, a)
    assert not home.b.portal_device_signed("person2", home.tablet_id, message, a)
    b = home.b
    with b.lock, b._tx():
        b._set_device_status(home.tablet_id, "revoked")
    assert not home.b.portal_device_signed("person", home.tablet_id, message, a)


def test_one_email_outside_a_signed_grant_from_request_to_send(home):
    """Step 67 (D19-C1): the agent asks for its access, the phone signs it; then one email outside it."""
    b = home.b
    b.root_requests.caps = {**copy.deepcopy(CAPS), "envelopes": {"person": {"recipients": [ACCT, BOSS], "endpoints": []}}}
    tab = home.tab()
    rid = b.root_requests.request("worker", "person", {"ops": ["send"], "recipients": [ACCT], "budget": 2,
                                                       "expires_in": 600}, "r67")["request"]
    assert decide(tab, home.phone, rid).json()["status"] == "approved"
    agent = b.root_requests.status("worker", rid)["handle"]
    mail = {"to": [BOSS], "subject": "Report", "body": "Here it is"}
    aid = b.approval_request("worker", agent, "mail.send", mail)["approval"]
    shown = tab.get("/api/approval?id=" + aid).json()["display"]
    assert "This is outside what you gave this agent." in shown and BOSS in shown
    assert decide(tab, home.phone, aid).json() == {"id": aid, "kind": "approval", "status": "approved"}
    assert b.mail_send("worker", agent, **mail, idem="m67", approval=aid) == "accepted"
    assert len(home.o.receiver.log) == 1
