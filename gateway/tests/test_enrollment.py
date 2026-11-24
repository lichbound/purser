"""Adding a phone on the portal (D33-C1, step 48): pending until confirmed, checked creation.

The broker's rules run in process; the portal runs on a real HTTPS socket over
the same broker. Pairing windows here come from a small stand-in with the
service's rules (single use, five wrong codes); the service's own windows are
exercised end to end in tests/process/test_phone_enrollment.py.
"""

import hashlib

import pytest

from harness.portal_lab import ORIGIN, Browser, b64url, make_cert, unb64url
from harness.soft_passkey import SoftPasskey
from purser import portal as portal_mod
from purser.broker import ENROLL_SECONDS, Broker, Denied, key_fingerprint
from purser.clock import VirtualClock
from purser.journal import Journal
from purser.portal import Portal
from purser.receiver import FakeReceiver
from purser.remote import person_message
from purser.store import VersionedStore
from purser.webauthn import check_registration

from test_approval import BOSS, Office


def denied(fn, *a, **kw):
    with pytest.raises(Denied) as exc:
        fn(*a, **kw)
    return exc.value.reason


def act(b, passkey, action, target="", peer="person"):
    c = b.person_challenge(peer, action, target)
    message = person_message(peer, c["nonce"], action, c["target"])
    return b.person_act(peer, c["nonce"], None, passkey.assert_(hashlib.sha256(message).digest()))


class Windows:
    """A pairing window with the service's rules, for portal tests."""

    class Refused(Exception):
        pass

    def __init__(self):
        self.window = None

    def open(self, peer, authority):
        self.window = {"peer": peer, "authority": authority, "code": "ABCDE-FGHJK", "attempts": 5}
        return self.window["code"]

    def take(self, code):
        from purser.broker_server import Refused
        w = self.window
        if w is None:
            raise Refused("no_pairing_window")
        if code != w["code"]:
            w["attempts"] -= 1
            if w["attempts"] <= 0:
                self.window = None
            raise Refused("wrong_code")
        self.window = None
        return w


@pytest.fixture(scope="module")
def cert(tmp_path_factory):
    return make_cert(tmp_path_factory.mktemp("enroll-tls"))


class Home:
    """A person with an enrolled laptop passkey (on the portal), a portal, and a window source."""

    def __init__(self, cert, vulns=(), portal_vulns=()):
        self.o = Office(vulns=vulns, keyless=("person",))
        self.b = self.o.broker
        self.laptop = SoftPasskey(rp_id="portal.test", origin=ORIGIN)
        self.laptop_id = self.b.register_human_passkey("person", self.laptop.public_key_spki,
                                                       self.laptop.credential_id, "portal.test", ORIGIN)
        self.windows = Windows()
        config = portal_mod.settings({"origin": ORIGIN, "cert": str(cert[0]), "key": str(cert[1]),
                                      "listen": "127.0.0.1", "port": 0})
        self.portal = Portal(self.b, config, portal_vulns, pairing=self.windows.take).start()
        self.cafile = cert[0]

    def browser(self):
        return Browser(self.portal.port, self.cafile)

    def open_window(self):
        """The laptop's signed `pair` action, as the service runs it."""
        result = act(self.b, self.laptop, "pair")
        return self.windows.open("person", result["authority"])

    def enroll(self, phone, code, **kw):
        return self.browser().enroll(phone, code, **kw)


@pytest.fixture
def make(cert):
    homes = []

    def build(vulns=(), portal_vulns=()):
        homes.append(Home(cert, vulns, portal_vulns))
        return homes[-1]
    yield build
    for h in homes:
        h.portal.stop()


@pytest.fixture
def home(make):
    return make()


def phone():
    return SoftPasskey(rp_id="portal.test", origin=ORIGIN)


# ---- the broker's rules -----------------------------------------------------------

def test_a_phone_added_under_a_device_waits_for_confirmation(make):
    for vulns, active_at_once in (((), False), (["enroll_without_existing_device"], True)):
        h = make(vulns)
        p = phone()
        r = h.enroll(p, h.open_window(), label="Matt's phone")
        assert r.status == 200
        enrolled = r.json()
        assert enrolled["person"] == "person" and enrolled["fingerprint"] == key_fingerprint(p.public_key_spki)
        assert (enrolled["status"] == "active") == active_at_once
        signed_in = h.browser().sign_in(p).status == 200
        assert signed_in == active_at_once


def test_a_pending_device_signs_nothing(make):
    for vulns, signs in (((), False), (["pending_device_signs"], True)):
        h = make(vulns)
        p = phone()
        did = h.enroll(p, h.open_window()).json()["device"]
        assert h.b.device_status(did)["status"] == "pending"
        aid = h.o.ask(to=(BOSS,))
        row = h.b._approval(aid)
        from purser import display
        from purser.remote import approval_message
        digest = display.digest(h.o.shown(aid))
        challenge = hashlib.sha256(approval_message(aid, row["op"], row["fingerprint"], digest, True)).digest()
        if signs:
            assert h.b.approval_decide("person", h.o.person, aid, True, None, digest,
                                       p.assert_(challenge))["status"] == "approved"
            assert act(h.b, p, "confirm_device", did)["action"] == "confirm_device"  # confirms itself
        else:
            assert denied(h.b.approval_decide, "person", h.o.person, aid, True, None, digest,
                          p.assert_(challenge)) == "bad_signature"
            assert denied(act, h.b, p, "confirm_device", did) == "bad_signature"  # not itself
            assert h.browser().sign_in(p).status == 401


def test_confirming_shows_the_fingerprint_and_activates(home):
    p = phone()
    did = home.enroll(p, home.open_window(), label="Matt's phone").json()["device"]
    c = home.b.person_challenge("person", "confirm_device", did)
    assert key_fingerprint(p.public_key_spki) in c["display"]
    assert '"Matt\'s phone"' in c["display"]
    listed = {d["device"]: d for d in home.b.device_list("person")["devices"]}[did]
    assert listed["status"] == "pending" and listed["fingerprint"] == key_fingerprint(p.public_key_spki)
    assert listed["label"] == "Matt's phone"
    result = act(home.b, home.laptop, "confirm_device", did)
    assert result["device"] == home.laptop_id
    assert home.b.device_status(did)["status"] == "active"
    tab = home.browser()
    assert tab.sign_in(p).status == 200 and tab.get("/api/me").json()["device"] == did
    events = [e for e in home.b.journal.entries if e["kind"] in ("person_key", "person_action")
              and e.get("device") in (did, home.laptop_id)]
    assert {"pending", "confirm_device"} <= {e.get("event") or e.get("action") for e in events}


def test_confirmation_has_a_deadline(home):
    p = phone()
    did = home.enroll(p, home.open_window()).json()["device"]
    home.o.clock.advance(ENROLL_SECONDS + 1)
    assert denied(home.b.person_challenge, "person", "confirm_device", did) == "unknown_device"
    assert {d["device"]: d for d in home.b.device_list("person")["devices"]}[did]["status"] == "expired"


def test_a_challenge_started_in_time_still_needs_time_at_signing(home):
    p = phone()
    did = home.enroll(p, home.open_window()).json()["device"]
    c = home.b.person_challenge("person", "confirm_device", did)
    home.o.clock.advance(ENROLL_SECONDS + 1)
    message = person_message("person", c["nonce"], "confirm_device", c["target"])
    assert denied(home.b.person_act, "person", c["nonce"], None,
                  home.laptop.assert_(hashlib.sha256(message).digest())) in ("unknown_device", "action_expired")


def test_only_the_persons_own_pending_devices(home):
    p = phone()
    did = home.enroll(p, home.open_window()).json()["device"]
    assert denied(home.b.person_challenge, "person", "confirm_device", home.laptop_id) == "unknown_device"
    assert denied(home.b.person_challenge, "person", "confirm_device", "d-999") == "unknown_device"
    assert denied(home.b.person_challenge, "person2", "confirm_device", did) == "unknown_device"


def test_the_operators_windows_enroll_directly(tmp_path):
    b = Broker(VersionedStore(), FakeReceiver(), VirtualClock(), Journal())
    p = phone()
    did = b.register_human_passkey("newcomer", p.public_key_spki, p.credential_id, "portal.test", ORIGIN)
    assert b.device_status(did)["status"] == "active"  # a first key, from the operator (D20)


def test_a_restart_discards_what_was_never_confirmed(tmp_path):
    db = tmp_path / "broker.db"
    clock = VirtualClock()
    b = Broker(VersionedStore(), FakeReceiver(), clock, Journal(), db_path=db)
    laptop = phone()
    laptop_id = b.register_human_passkey("matt", laptop.public_key_spki, laptop.credential_id,
                                         "portal.test", ORIGIN)
    authority = act(b, laptop, "pair", peer="matt")["authority"]
    p = phone()
    did = b.register_human_passkey("matt", p.public_key_spki, p.credential_id, "portal.test", ORIGIN,
                                   None, authority)
    assert b.device_status(did)["status"] == "pending"
    b.db.close()
    b = Broker(VersionedStore(), FakeReceiver(), VirtualClock(), Journal(), db_path=db)
    assert b.device_status(did)["status"] == "discarded"
    assert denied(b.person_challenge, "matt", "confirm_device", did) == "unknown_device"
    assert b.device_status(laptop_id)["status"] == "active"
    assert any(e.get("event") == "discarded" and e.get("device") == did for e in b.journal.entries)


# ---- the portal's checks ----------------------------------------------------------

def test_the_code_is_used_once(home):
    code = home.open_window()
    assert home.enroll(phone(), code).status == 200
    r = home.enroll(phone(), code)
    assert (r.status, r.json()) == (400, {"error": "code"})


def test_a_wrong_code_is_refused(home):
    home.open_window()
    r = home.enroll(phone(), "ZZZZZ-ZZZZZ")
    assert (r.status, r.json()) == (400, {"error": "code"})


@pytest.mark.parametrize("bad", [
    dict(user_verified=False), dict(user_present=False), dict(origin="https://attacker.example"),
    dict(rp_id="attacker.example"), dict(kind="webauthn.get"), dict(reported_id="b3RoZXItaWQ"),
    dict(attached=False), dict(origin="https://portal.test:9999"),
], ids=["no-verification", "not-present", "other-origin", "other-site", "get-not-create",
        "other-credential", "no-credential", "other-port"])
def test_a_creation_that_doesnt_hold_is_refused_and_keeps_the_code(make, bad):
    h = make()
    code = h.open_window()
    r = h.enroll(phone(), code, **bad)
    assert (r.status, r.json()) == (400, {"error": "passkey"})
    assert h.enroll(phone(), code).status == 200  # the code wasn't burned
    v = make(portal_vulns=["enroll_unchecked_create"])
    if bad != dict(attached=False):  # with no key attached there's nothing to add, even unchecked
        assert v.enroll(phone(), v.open_window(), **bad).status == 200


def test_an_enroll_challenge_doesnt_sign_in_and_a_signin_challenge_doesnt_enroll(home):
    tab = home.browser()
    begin = tab.post("/api/enroll/begin").json()
    a = home.laptop.assert_(unb64url(begin["challenge"]))
    r = tab.post("/api/signin/finish", {"id": begin["id"], "credential_id": home.laptop.credential_id,
                                        **{k: b64url(v) for k, v in a.items()}})
    assert r.status == 401
    code = home.open_window()
    begin = tab.post("/api/signin/begin").json()
    created = phone().create(unb64url(begin["challenge"]))
    r = tab.post("/api/enroll/finish", {"id": begin["id"], "code": code,
                                        "credential_id": created["credential_id"],
                                        "client_data_json": b64url(created["client_data_json"]),
                                        "authenticator_data": b64url(created["authenticator_data"])})
    assert (r.status, r.json()) == (400, {"error": "passkey"})


@pytest.mark.parametrize("label", ["x" * 41, "\x1b[31mred", "bell\x07"])
def test_a_label_is_short_plain_text(home, label):
    r = home.enroll(phone(), home.open_window(), label=label)
    assert (r.status, r.json()) == (400, {"error": "label"})


def test_a_labels_spacing_is_collapsed(home):
    did = home.enroll(phone(), home.open_window(), label="  my\n  phone ").json()["device"]
    assert {d["device"]: d for d in home.b.device_list("person")["devices"]}[did]["label"] == "my phone"


def test_a_revoked_opener_adds_nothing(home):
    code = home.open_window()
    other = phone()  # a second enrolled device revokes the laptop meanwhile
    did = home.b.register_human_passkey("person", other.public_key_spki, other.credential_id,
                                        "portal.test", ORIGIN, None, {"device": home.laptop_id})
    act(home.b, home.laptop, "confirm_device", did)
    act(home.b, other, "revoke_device", home.laptop_id)
    r = home.enroll(phone(), code)
    assert (r.status, r.json()) == (400, {"error": "refused"})


def test_without_a_pairing_source_nothing_is_added(cert):
    o = Office()
    config = portal_mod.settings({"origin": ORIGIN, "cert": str(cert[0]), "key": str(cert[1]),
                                  "listen": "127.0.0.1", "port": 0})
    p = Portal(o.broker, config).start()
    try:
        tab = Browser(p.port, cert[0])
        begin = tab.post("/api/enroll/begin").json()
        created = phone().create(unb64url(begin["challenge"]))
        r = tab.post("/api/enroll/finish", {"id": begin["id"], "code": "ABCDE-FGHJK",
                                            "credential_id": created["credential_id"],
                                            "client_data_json": b64url(created["client_data_json"]),
                                            "authenticator_data": b64url(created["authenticator_data"])})
        assert (r.status, r.json()) == (400, {"error": "code"})
    finally:
        p.stop()


# ---- reading a creation -----------------------------------------------------------

def test_the_key_read_is_the_key_made():
    p = phone()
    created = p.create(b"c" * 32)
    raw = unb64url(created["credential_id"])
    assert check_registration("portal.test", ORIGIN, b"c" * 32, created["client_data_json"],
                              created["authenticator_data"], raw) == p.public_key_spki


@pytest.mark.parametrize("cut", [10, 37, 54, 60, 90, -1])
def test_a_truncated_creation_is_refused_not_crashed(cut):
    p = phone()
    created = p.create(b"c" * 32)
    auth = created["authenticator_data"][:cut]
    result = check_registration("portal.test", ORIGIN, b"c" * 32, created["client_data_json"], auth,
                                unb64url(created["credential_id"]))
    assert isinstance(result, str)


def test_only_es256_keys():
    p = phone()
    created = p.create(b"c" * 32)
    auth = bytearray(created["authenticator_data"])
    i = auth.index(bytes([0x03, 0x26]))
    auth[i + 1] = 0x38  # alg -25, not -7
    auth[i + 2:i + 2] = b"\x18"  # (CBOR: 0x38 0x18 = -25)
    assert check_registration("portal.test", ORIGIN, b"c" * 32, created["client_data_json"], bytes(auth),
                              unb64url(created["credential_id"])) == "key unreadable"


def test_the_fingerprint_is_the_documented_one():
    """The phone computes it itself (SHA-256 of its key, 16 hex digits); both must agree."""
    p = phone()
    digest = hashlib.sha256(p.public_key_spki).hexdigest().upper()
    assert key_fingerprint(p.public_key_spki) == " ".join(digest[i:i + 4] for i in range(0, 16, 4))
