"""Web Push notices (D33-C2, step 49): generic, encrypted, rate-limited, only to known push services.

A lab push service on localhost stands in for Apple's or Google's; each
`Subscriber` decrypts what reaches it and checks the VAPID signature with code
written independently of purser/push.py. The sender runs one pass at a time on
a test clock. Each protection runs against its vulnerable switch.
"""

import hashlib

import pytest

from harness.portal_lab import ORIGIN, Browser, make_cert
from harness.push_service import PushService, Subscriber, check_vapid
from harness.soft_passkey import SoftPasskey
from purser import portal as portal_mod
from purser import push
from purser.portal import Portal
from purser.remote import person_message

from test_approval import BOSS, Office


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


@pytest.fixture(scope="module")
def cert(tmp_path_factory):
    return make_cert(tmp_path_factory.mktemp("push-portal-tls"))


@pytest.fixture
def service(tmp_path):
    s = PushService(tmp_path / "push-tls")
    yield s
    s.close()


class Home:
    """A person with a portal passkey on a phone, a portal, and a sender on a test clock."""

    def __init__(self, cert, service, vulns=()):
        self.o = Office(keyless=("person",))
        self.b = self.o.broker
        self.service = service
        self.phone = SoftPasskey(rp_id="portal.test", origin=ORIGIN)
        self.phone_id = self.b.register_human_passkey("person", self.phone.public_key_spki,
                                                      self.phone.credential_id, "portal.test", ORIGIN)
        config = portal_mod.settings({"origin": ORIGIN, "cert": str(cert[0]), "key": str(cert[1]),
                                      "listen": "127.0.0.1", "port": 0})
        self.portal = Portal(self.b, config, [v for v in vulns if v in portal_mod.VULNERABILITIES]).start()
        self.clock = Clock()
        self.notifier = push.Notifier(self.b, self.portal, ORIGIN, extra_hosts=["localhost"],
                                      cafile=str(service.cert), now=self.clock, sleep=lambda s: None,
                                      vulns=[v for v in vulns if v in push.VULNERABILITIES])
        self.portal.notifier = self.notifier
        self.cafile = cert[0]

    def browser(self):
        return Browser(self.portal.port, self.cafile)

    def subscribed(self, kind="sub"):
        """The phone signs in and subscribes, as its page does."""
        sub = Subscriber(self.service, kind)
        tab = self.browser()
        assert tab.sign_in(self.phone).status == 200
        r = tab.post("/api/push/subscribe", sub.subscription())
        assert r.status == 200, r.body
        return sub


@pytest.fixture
def make(cert, service):
    homes = []

    def build(vulns=()):
        homes.append(Home(cert, service, vulns))
        return homes[-1]
    yield build
    for h in homes:
        h.portal.stop()


@pytest.fixture
def home(make):
    return make()


# ---- where a push may go ----------------------------------------------------------

@pytest.mark.parametrize("endpoint", [
    "https://fcm.googleapis.com/fcm/send/abc", "https://web.push.apple.com/QGx", "https://api.push.apple.com/x",
    "https://updates.push.services.mozilla.com/wpush/v2/x", "https://wns2-par02p.notify.windows.com/w/?token=x",
    "https://fcm.googleapis.com:443/fcm/send/abc",
])
def test_known_push_services_are_allowed(endpoint):
    assert push.endpoint_allowed(endpoint)


@pytest.mark.parametrize("endpoint", [
    "http://fcm.googleapis.com/fcm/send/abc", "https://fcm.googleapis.com.attacker.example/x",
    "https://attacker.example/push.apple.com", "https://notpush.apple.com.example/x",
    "https://127.0.0.1/x", "https://[::1]/x", "https://10.0.0.5/x", "https://localhost/x",
    "https://fcm.googleapis.com:8443/x", "https://user@fcm.googleapis.com/x", "https://xpush.apple.com/x",
    "ftp://fcm.googleapis.com/x", "https://fcm.googleapis.com/x#frag", 7, "https://" + "a" * 3000,
])
def test_anything_else_is_refused(endpoint):
    assert not push.endpoint_allowed(endpoint)


def test_a_lab_adds_its_own_host_explicitly():
    assert push.endpoint_allowed("https://localhost:8443/sub/x", extra_hosts=("localhost",))
    assert push.endpoint_allowed("https://10.0.0.5/x", vulns={"push_any_endpoint"})


def test_subscribing_checks_the_endpoint(make, service):
    for vulns, accepted in (((), False), (["push_any_endpoint"], True)):
        h = make(vulns)
        tab = h.browser()
        assert tab.sign_in(h.phone).status == 200
        sub = Subscriber(service).subscription()
        for bad in ("https://192.168.1.1/admin", "https://intranet.example/hook"):
            r = tab.post("/api/push/subscribe", {**sub, "endpoint": bad})
            assert (r.status == 200) == accepted, (bad, r.body)


def test_subscribing_needs_a_session_and_good_keys(home, service):
    sub = Subscriber(service).subscription()
    tab = home.browser()
    assert tab.post("/api/push/subscribe", sub).status == 401
    assert tab.sign_in(home.phone).status == 200
    assert tab.post("/api/push/subscribe", {**sub, "p256dh": push.b64url(b"\x04" + b"\x01" * 64)}).json() == {
        "error": "keys"}
    assert tab.post("/api/push/subscribe", {**sub, "auth": push.b64url(b"x" * 15)}).json() == {"error": "keys"}
    assert tab.post("/api/push/subscribe", {"endpoint": sub["endpoint"]}).json() == {"error": "malformed"}
    assert tab.post("/api/push/subscribe", sub, origin="https://attacker.example").status == 403
    assert tab.get("/api/push").json()["subscribed"] is False
    assert tab.post("/api/push/subscribe", sub).status == 200
    info = tab.get("/api/push").json()
    assert info["available"] and info["subscribed"] and info["key"] == home.notifier.public_key()
    assert tab.post("/api/push/unsubscribe").json() == {"unsubscribed": True}
    assert tab.get("/api/push").json()["subscribed"] is False
    events = [e["event"] for e in home.b.journal.entries if e["kind"] == "push"]
    assert events == ["subscribed", "unsubscribed"]
    assert all("endpoint" not in e for e in home.b.journal.entries if e["kind"] == "push")


# ---- what is sent, and when ------------------------------------------------------

def test_one_generic_encrypted_signed_notice(home, service):
    sub = home.subscribed()
    assert home.notifier.tick() == []  # nothing waits
    home.o.ask(to=(BOSS,), body="The secret quarterly numbers")
    assert home.notifier.tick() == [(home.phone_id, "waiting")]
    [entry] = service.to(sub)
    assert sub.notice(entry) == push.WAITING
    assert b"quarterly" not in entry["body"] and b"mail.send" not in entry["body"]
    assert entry["headers"]["content-encoding"] == "aes128gcm" and entry["headers"]["urgency"] == "normal"
    claims = check_vapid(entry, f"https://localhost:{service.port}")
    assert claims["sub"] == ORIGIN and claims["k"] == home.notifier.public_key()
    assert set(claims) == {"aud", "exp", "sub", "k"}  # nothing about the person or the request


def test_the_notice_never_names_what_waits(make, service):
    for vulns, leaks in (((), False), (["push_payload_details"], True)):
        h = make(vulns)
        sub = h.subscribed()
        h.o.ask(to=(BOSS,))
        h.notifier.tick()
        text = sub.notice(service.to(sub)[-1])["body"]
        assert ("mail.send" in text) == leaks


def test_both_texts_are_the_same_length_on_the_wire():
    sizes = {len(push.encrypt(push.notice_body(n), _point(), b"a" * 16)) for n in (push.WAITING, push.RECOVERY)}
    assert len(sizes) == 1


def _point():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    return ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def test_never_twice_for_the_same_items_and_at_most_every_two_minutes(make, service):
    for vulns, repeats in (((), False), (["push_repeat"], True)):
        h = make(vulns)
        sub = h.subscribed()
        h.o.ask(to=(BOSS,))
        assert len(h.notifier.tick()) == 1
        assert (len(h.notifier.tick()) == 1) == repeats  # the same item again
        if repeats:
            continue
        h.o.ask(to=(BOSS,), body="another")
        h.clock.t += push.COALESCE_SECONDS - 1
        assert h.notifier.tick() == []  # too soon
        h.clock.t += 2
        assert len(h.notifier.tick()) == 1  # the new item, now
        h.clock.t += push.COALESCE_SECONDS + 1
        assert h.notifier.tick() == []  # the same items, even once allowed again
        assert len(service.to(sub)) == 2


def test_a_revoked_device_gets_nothing_and_its_subscription_ends(make, service):
    for vulns, still in (((), False), (["push_to_revoked_device"], True)):
        h = make(vulns)
        sub = h.subscribed()
        b = h.b
        with b.lock, b._tx():
            b._set_device_status(h.phone_id, "revoked")
        h.o.ask(to=(BOSS,))
        assert (len(h.notifier.tick()) == 1) == still
        assert b.push_subscribed(h.phone_id) == still
        if not still:
            assert any(e["kind"] == "push" and e["event"] == "dropped" for e in b.journal.entries)


def test_a_gone_subscription_is_dropped(home, service):
    sub = home.subscribed("gone")
    home.o.ask(to=(BOSS,))
    assert home.notifier.tick() == []
    assert len(service.to(sub)) == 1 and not home.b.push_subscribed(home.phone_id)
    assert home.notifier.stats["dropped"] == 1


def test_a_failing_service_is_retried_three_times_and_authority_is_untouched(home, service):
    sub = home.subscribed("fail")
    aid = home.o.ask(to=(BOSS,))
    assert home.notifier.tick() == []
    assert len(service.to(sub)) == 3 and home.notifier.stats["failed"] == 1
    assert home.b.push_subscribed(home.phone_id)  # kept, for next time
    assert home.b._approval(aid)["status"] == "pending"


def test_a_redirect_is_never_followed(make, service):
    for vulns, followed in (((), False), (["push_follows_redirects"], True)):
        h = make(vulns)
        target = Subscriber(service)
        service.redirect_to = target.endpoint
        sub = h.subscribed("redirect")
        h.o.ask(to=(BOSS,))
        h.notifier.tick()
        assert bool(service.to(target)) == followed
        assert len(service.to(sub)) == 1  # a refusal isn't retried


def test_a_recovery_is_loud_and_repeats(home, service):
    sub = home.subscribed()
    home.b.begin_enrollment("person")  # someone asks the operator for a new device
    assert home.notifier.tick() == [(home.phone_id, "recovery")]
    entry = service.to(sub)[-1]
    assert sub.notice(entry) == push.RECOVERY and entry["headers"]["urgency"] == "high"
    home.clock.t += 3600
    assert home.notifier.tick() == []
    home.clock.t += push.RECOVERY_REPEAT_SECONDS
    assert home.notifier.tick() == [(home.phone_id, "recovery")]


def test_after_a_restart_what_still_waits_is_notified_once(make, service, cert):
    h = make()
    sub = h.subscribed()
    h.o.ask(to=(BOSS,))
    h.notifier.tick()
    again = push.Notifier(h.b, h.portal, ORIGIN, extra_hosts=["localhost"], cafile=str(service.cert),
                          now=h.clock, sleep=lambda s: None)
    assert again.public_key() == h.notifier.public_key()  # the VAPID key is kept, in the Locker
    assert len(again.tick()) == 1 and again.tick() == []
    assert len(service.to(sub)) == 2


def test_the_vapid_key_is_sealed_in_the_locker(home):
    row = home.b.db.execute("SELECT cipher FROM credential_versions WHERE ref = ?", (push.VAPID_REF,)).fetchone()
    d = format(home.notifier.key.private_numbers().private_value, "064x")
    assert row is not None and d.encode() not in row[0]


def test_unknown_vulnerability_is_refused(home):
    with pytest.raises(ValueError):
        push.Notifier(home.b, home.portal, ORIGIN, vulns=["push_typo"])


def test_the_service_worker_is_served_and_allowed(home):
    r = home.browser().get("/sw.js")
    assert r.status == 200 and r.headers["Content-Type"].startswith("text/javascript")
    assert "worker-src 'self'" in r.headers["Content-Security-Policy"]
    assert b"Authorization" not in r.body and b"sessionStorage" not in r.body


def test_only_an_active_device_of_the_person_subscribes(home, service):
    from purser.broker import Denied
    sub = Subscriber(service)
    args = (sub.endpoint, sub.public, sub.auth)
    with pytest.raises(Denied):
        home.b.push_subscribe("person2", home.phone_id, *args)  # someone else's device
    b = home.b
    with b.lock, b._tx():
        b._set_device_status(home.phone_id, "revoked")
    with pytest.raises(Denied):
        home.b.push_subscribe("person", home.phone_id, *args)
    assert not home.b.push_subscribed(home.phone_id)


def test_switching_off_ends_only_this_devices_subscription(home, service):
    other = SoftPasskey(rp_id="portal.test", origin=ORIGIN)
    other_id = home.b.register_human_passkey("person", other.public_key_spki, other.credential_id,
                                             "portal.test", ORIGIN, None, {"device": home.phone_id})
    c = home.b.person_challenge("person", "confirm_device", other_id)
    message = person_message("person", c["nonce"], "confirm_device", c["target"])
    home.b.person_act("person", c["nonce"], None, home.phone.assert_(hashlib.sha256(message).digest()))
    home.subscribed()
    tab = home.browser()
    assert tab.sign_in(other).status == 200
    assert tab.post("/api/push/subscribe", Subscriber(service).subscription()).status == 200
    assert tab.post("/api/push/unsubscribe").json() == {"unsubscribed": True}
    assert home.b.push_subscribed(home.phone_id) and not home.b.push_subscribed(other_id)



# ---- a failed notice stays due (step 52, review I1) ----------------------------------

def test_an_outage_delays_a_notice_but_never_loses_it(make, service):
    for vulns, recovered in (((), True), (["push_marks_before_delivery"], False)):
        h = make(vulns)
        sub = h.subscribed("flaky")
        service.down = True
        aid = h.o.ask(to=(BOSS,))
        assert h.notifier.tick() == []
        assert len(service.to(sub)) == 3 and h.notifier.stats["failed"] == 1
        service.down = False
        assert h.notifier.tick() == []  # not every pass: a pause after a failure
        h.clock.t += push.RETRY_AFTER_FAILURE_SECONDS
        delivered = h.notifier.tick()
        assert (delivered == [(h.phone_id, "waiting")]) == recovered
        if recovered:
            assert sub.notice(service.to(sub)[-1]) == push.WAITING
            h.clock.t += push.COALESCE_SECONDS + 1
            assert h.notifier.tick() == []  # once delivered, not again for the same item
        assert h.b._approval(aid)["status"] == "pending"  # authority untouched either way
        service.down = False


def test_a_failed_recovery_notice_is_retried_within_minutes(make, service):
    for vulns, recovered in (((), True), (["push_marks_before_delivery"], False)):
        h = make(vulns)
        sub = h.subscribed("flaky")
        service.down = True
        h.b.begin_enrollment("person")
        assert h.notifier.tick() == []
        service.down = False
        h.clock.t += push.RETRY_AFTER_FAILURE_SECONDS
        assert (h.notifier.tick() == [(h.phone_id, "recovery")]) == recovered
        if recovered:
            entry = service.to(sub)[-1]
            assert sub.notice(entry) == push.RECOVERY and entry["headers"]["urgency"] == "high"
