"""The operator beside the portal (D33-C4, step 51), against a running service.

A phone is enrolled, confirmed and signed in to the portal (steps 48-49). The
operator's socket and pane then see its session, its notice subscription and
every person's devices, never a token, its hash, an endpoint, a key or a
credential ID, and can sign people out. Outcomes are checked from outside:
the portal's own answers and the journal in the state database.
"""

import json
import sqlite3

import pytest

from harness.push_service import PushService, Subscriber
from purser import pane
from test_push_service import phone_signed_in, start


@pytest.fixture
def push_service(tmp_path):
    p = PushService(tmp_path / "push-tls")
    yield p
    p.close()


def secrets_in(text, tab, sub, s):
    """Anything in an operator answer that must never be there."""
    found = []
    if tab.token in text:
        found.append("token")
    import hashlib
    if hashlib.sha256(tab.token.encode()).hexdigest() in text:
        found.append("token hash")
    if sub.endpoint in text:
        found.append("endpoint")
    if tab.phone.credential_id in text:
        found.append("credential id")
    if tab.phone.public_key_spki.hex() in text:
        found.append("key")
    return found


@pytest.mark.parametrize("vulns, leak", [
    ((), None), (("pane_shows_session_tokens",), "token hash"), (("pane_shows_push_endpoints",), "endpoint"),
    (("pane_shows_device_keys",), "credential id"),
], ids=["real", "pane_shows_session_tokens", "pane_shows_push_endpoints", "pane_shows_device_keys"])
def test_the_operator_sees_the_portal_but_no_secret(tmp_path, push_service, vulns, leak):
    s = start(tmp_path, push_service, vulns)
    try:
        _, _, did, tab = phone_signed_in(s)
        sub = Subscriber(push_service)
        assert tab.post("/api/push/subscribe", sub.subscription()).status == 200
        portal = s.ok("view.portal")["portal"]
        [session] = portal["sessions"]
        assert (session["person"], session["device"]) == ("matt", did)
        [subscription] = portal["push"]["subscriptions"]
        assert subscription == {"device": did, "person": "matt", "host": "localhost",
                                **({"endpoint": sub.endpoint} if leak == "endpoint" else {})}
        devices = {d["device"]: d for d in s.ok("view.devices")["devices"]}
        assert devices[did]["status"] == "active" and devices[did]["where"] == "portal"
        everything = json.dumps([s.ok("view.portal"), s.ok("view.devices"), s.ok("view.agents"),
                                 s.ok("view.journal", after=0, limit=500)])
        found = secrets_in(everything, tab, sub, s)
        assert found == [] if leak is None else leak in found
    finally:
        s.stop()


def test_the_operator_signs_people_out(tmp_path, push_service):
    s = start(tmp_path, push_service)
    try:
        _, _, _, tab = phone_signed_in(s)
        assert tab.get("/api/me").status == 200
        with pytest.raises(ValueError):  # the pane's own rule: a typed confirmation
            pane.act(s.state, "portal_signout", {})
        assert pane.act(s.state, "portal_signout", {"person": "bob", "confirm": "sign out"}) == {"signed_out": 0}
        assert tab.get("/api/me").status == 200
        assert pane.act(s.state, "portal_signout", {"confirm": "sign out"}) == {"signed_out": 1}
        assert tab.get("/api/me").status == 401
        assert s.ok("view.portal")["portal"]["sessions"] == []
        with sqlite3.connect(s.state / "broker.db") as db:
            entries = [json.loads(b) for (b,) in db.execute("SELECT body FROM journal ORDER BY seq")]
        actions = [(e.get("person"), e.get("ended")) for e in entries
                   if e["kind"] == "operator" and e.get("action") == "portal.signout"]
        assert actions == [("bob", 0), (None, 1)]
        # Signing in again works: the operator stopped sessions, not the person's devices.
        assert tab.sign_in(tab.phone).status == 200
    finally:
        s.stop()


def test_an_unconfirmed_signout_only_on_the_broken_pane(tmp_path, push_service):
    s = start(tmp_path, push_service)
    try:
        _, _, _, tab = phone_signed_in(s)
        assert pane.act(s.state, "portal_signout", {}, vulns={"pane_signout_unconfirmed"}) == {"signed_out": 1}
        assert tab.get("/api/me").status == 401
    finally:
        s.stop()


def test_without_a_portal_the_views_say_so(tmp_path):
    from test_service import Running
    s = Running(tmp_path / "plain").start()
    try:
        assert s.ok("view.portal") == {"portal": None}
        assert s.op("portal.signout")["ok"] is False
        assert s.ok("view.devices") == {"devices": []}
    finally:
        s.stop()


def test_the_pane_shows_the_portal_and_its_button_works(tmp_path, push_service):
    from test_operator_pane import Pane, act as press
    s = start(tmp_path, push_service)
    p = None
    try:
        _, _, did, tab = phone_signed_in(s)
        p = Pane(s.state)
        assert p.get("/api/portal")[0] == 401  # the pane's own sign-in, unchanged
        p.login()
        status, _, body = p.get("/api/portal")
        assert status == 200 and json.loads(body)["portal"]["sessions"][0]["device"] == did
        status, _, body = p.get("/api/devices")
        assert status == 200 and did in {d["device"] for d in json.loads(body)["devices"]}
        page = p.get("/")[2]
        assert b'data-tab="portal"' in page and b'data-tab="devices"' in page
        assert press(p, "portal_signout", {"confirm": "sign out"}, origin="http://evil.example")[0] == 403
        assert tab.get("/api/me").status == 200
        status, data = press(p, "portal_signout", {"confirm": "sign out"})
        assert (status, json.loads(data)) == (200, {"signed_out": 1})
        assert tab.get("/api/me").status == 401
    finally:
        if p:
            p.close()
        s.stop()


def test_the_portal_never_mentions_the_operator():
    from test_service import GATEWAY
    for name in ("index.html", "app.js", "sw.js"):
        text = (GATEWAY / "purser" / "portal_assets" / name).read_text().lower()
        for word in ("purser-admin", "/api/act/", "x-purser-pane", ":8760", "#token="):  # no control or link
            assert word not in text, (name, word)
