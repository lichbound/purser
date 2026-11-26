"""Web Push notices from a running service (D33-C2, step 49), end to end.

Matt's Mac pairs, adds and confirms a phone (step 48); the phone signs in to
the portal and subscribes, with a lab push service on localhost. The operator
then stages an account change for Matt, which waits for his signature: the
lab push service receives one generic notice, which the phone's subscriber
decrypts. Revoking the phone ends its notices and its subscription, read from
the state database.
"""

import json
import sqlite3
import time

import pytest

from harness.portal_lab import ORIGIN, Browser, make_cert
from harness.push_service import PushService, Subscriber
from harness.soft_passkey import SoftPasskey
from test_phone_enrollment import helper_act, open_window
from test_root_requests_service import configured, pair
from test_service import Running


def start(tmp_path, push, vulns=()):
    state = tmp_path / "service"
    configured(state)
    cert, key = make_cert(tmp_path / "portal-tls")
    values = json.loads((state / "service.json").read_text())
    values["portal"] = {"origin": ORIGIN, "cert": str(cert), "key": str(key), "listen": "127.0.0.1",
                        "port": 0, "push_hosts": ["localhost"], "push_ca": str(push.cert),
                        "push_interval": 0.2}
    (state / "service.json").write_text(json.dumps(values))
    s = Running(state, vulns).start()
    s.cafile = cert
    return s


def phone_signed_in(s):
    mac, mac_key = pair(s)
    phone = SoftPasskey(rp_id="portal.test", origin=ORIGIN)
    port = s.ok("status")["portal"]["port"]
    did = Browser(port, s.cafile).enroll(phone, open_window(mac, mac_key)).json()["device"]
    assert helper_act(mac, mac_key, "confirm_device", did)["ok"]
    tab = Browser(port, s.cafile)
    assert tab.sign_in(phone).status == 200
    tab.phone = phone
    return mac, mac_key, did, tab


def wait_for(predicate, seconds=10):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.1)
    return False


def stage_account_change(s):
    return s.ok("account.add", name="matt/api", kind="http", config={"origin": "https://api.example.test"},
                header="Authorization", credential="Bearer synthetic-push49", idem="push49")


@pytest.fixture
def push_service(tmp_path):
    p = PushService(tmp_path / "push-tls")
    yield p
    p.close()


@pytest.mark.realtime
def test_a_waiting_request_reaches_the_phone_once_and_says_nothing_of_it(tmp_path, push_service):
    s = start(tmp_path, push_service)
    try:
        mac, mac_key, did, tab = phone_signed_in(s)
        sub = Subscriber(push_service)
        assert tab.post("/api/push/subscribe", sub.subscription()).status == 200
        time.sleep(0.6)
        assert push_service.to(sub) == []  # nothing waits yet
        staged = stage_account_change(s)
        assert staged["status"] == "pending"
        assert wait_for(lambda: push_service.to(sub))
        time.sleep(0.8)  # more passes: still one
        [entry] = push_service.to(sub)
        notice = sub.notice(entry)
        assert notice == {"title": "Purser", "body": "Something is waiting for you.", "kind": "waiting"}
        assert b"matt/api" not in entry["body"] and b"synthetic" not in entry["body"]
        push = s.ok("status")["portal"]["push"]
        assert push["available"] and push["sent"] == 1 and push["subscriptions"] == 1
        # Revoked on the Mac: no more notices, and the subscription ends.
        assert helper_act(mac, mac_key, "revoke_device", did)["ok"]
        s.ok("account.add", name="matt/api2", kind="http", config={"origin": "https://api2.example.test"},
             header="Authorization", credential="Bearer synthetic-push49b", idem="push49b")
        assert wait_for(lambda: s.ok("status")["portal"]["push"]["subscriptions"] == 0)
        time.sleep(0.6)
        assert len(push_service.to(sub)) == 1
        with sqlite3.connect(s.state / "broker.db") as db:
            events = [json.loads(b)["event"] for (b,) in db.execute(
                "SELECT body FROM journal WHERE body LIKE '%\"kind\": \"push\"%' ORDER BY seq")]
            assert events == ["subscribed", "dropped"]
            assert db.execute("SELECT COUNT(*) FROM push_subscriptions").fetchone() == (0,)
    finally:
        s.stop()


@pytest.mark.parametrize("vulns", [(), ("push_any_endpoint",)], ids=["real", "push_any_endpoint"])
def test_the_service_refuses_other_endpoints(tmp_path, push_service, vulns):
    s = start(tmp_path, push_service, vulns)
    try:
        _, _, _, tab = phone_signed_in(s)
        sub = Subscriber(push_service).subscription()
        r = tab.post("/api/push/subscribe", {**sub, "endpoint": "https://192.168.0.1/hook"})
        assert (r.status == 200) == bool(vulns), r.body
    finally:
        s.stop()
