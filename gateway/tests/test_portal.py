"""The person's portal (D33, step 47): passkey sign-in on its own origin, read-only views.

The portal runs as in the service, on a real HTTPS socket with a lab
certificate, over an in-process broker. Each protection is run against its
vulnerable switch: the attack fails on the real build and succeeds on the switch.
"""

import hashlib
import json

import pytest

from harness.portal_lab import ORIGIN, Browser, make_cert
from harness.soft_passkey import SoftPasskey
from purser import portal as portal_mod
from purser.portal import IDLE_SECONDS, SESSION_SECONDS, Portal
from purser.remote import person_message

from test_approval import BOSS, Office


def confirm(b, did, passkey, peer="person"):
    """The person confirms a pending device, signing on one already enrolled (D33-C1)."""
    c = b.person_challenge(peer, "confirm_device", did)
    message = person_message(peer, c["nonce"], "confirm_device", c["target"])
    return b.person_act(peer, c["nonce"], None, passkey.assert_(hashlib.sha256(message).digest()))


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


@pytest.fixture(scope="module")
def cert(tmp_path_factory):
    return make_cert(tmp_path_factory.mktemp("portal-tls"))


class Home:
    """An Office whose person has a portal passkey, a helper passkey, and a portal."""

    def __init__(self, cert, vulns=()):
        self.o = Office(keyless=("person",))
        b = self.o.broker
        self.phone = SoftPasskey(rp_id="portal.test", origin=ORIGIN)
        self.phone_id = b.register_human_passkey("person", self.phone.public_key_spki,
                                                 self.phone.credential_id, "portal.test", ORIGIN)
        self.helper = SoftPasskey()  # the device helper's passkey, on localhost
        self.helper_id = b.register_human_passkey("person", self.helper.public_key_spki,
                                                  self.helper.credential_id, "localhost",
                                                  self.helper.origin, None, {"device": self.phone_id})
        confirm(b, self.helper_id, self.phone)
        self.clock = Clock()
        config = portal_mod.settings({"origin": ORIGIN, "cert": str(cert[0]), "key": str(cert[1]),
                                      "listen": "127.0.0.1", "port": 0})
        self.portal = Portal(b, config, vulns, now=self.clock).start()
        self.cafile = cert[0]

    def browser(self, **kw):
        return Browser(self.portal.port, self.cafile, **kw)

    def signed_in(self):
        tab = self.browser()
        assert tab.sign_in(self.phone).status == 200
        return tab

    def close(self):
        self.portal.stop()


@pytest.fixture
def make(cert):
    homes = []

    def build(vulns=()):
        homes.append(Home(cert, vulns))
        return homes[-1]
    yield build
    for h in homes:
        h.close()


@pytest.fixture
def home(make):
    return make()


def signin_entries(h):
    return [e for e in h.o.broker.journal.entries if e["kind"] == "portal"]


# ---- the page and its headers ------------------------------------------------------

def test_the_page_carries_no_data_and_strict_headers(home):
    r = home.browser().get("/")
    assert r.status == 200 and b"<title>Purser</title>" in r.body
    csp = r.headers["Content-Security-Policy"]
    assert "script-src 'self'" in csp and "frame-ancestors 'none'" in csp and "unsafe" not in csp
    assert r.headers["Strict-Transport-Security"].startswith("max-age=")
    assert r.headers["Cache-Control"] == "no-store"
    for path in ("/app.js", "/style.css", "/manifest.webmanifest", "/icon.svg"):
        assert home.browser().get(path).status == 200
    assert b"person" not in r.body and b"invoice" not in r.body


def test_only_tls_1_3(home):
    import ssl
    with pytest.raises(ssl.SSLError):
        home.browser(tls_version=ssl.TLSVersion.TLSv1_2).get("/")


def test_data_needs_a_session(make):
    h = make()
    for path in portal_mod.GET_VIEWS:
        assert h.browser().get(path + "?person=person").status == 401
    v = make(["portal_no_session"])
    assert v.browser().get("/api/grants?person=person").status == 200


def test_another_host_name_is_refused(make):
    h = make()
    for host in ("attacker.example", "portal.test", "portal.test:9999", "portal.test:8755.attacker.example"):
        assert h.browser().get("/", host=host).status == 403
    assert h.browser().post("/api/signin/begin", host="attacker.example").status == 403
    v = make(["portal_any_host"])
    assert v.browser().get("/", host="attacker.example").status == 200


def test_a_post_needs_the_portals_origin_and_header(make):
    h = make()
    tab = h.browser()
    assert tab.post("/api/signin/begin", origin="https://attacker.example").status == 403
    assert tab.post("/api/signin/begin", origin=None).status == 403
    assert tab.post("/api/signin/begin", portal_header=False).status == 403
    assert tab.post("/api/signin/begin").status == 200
    v = make(["portal_no_origin_check"])
    assert v.browser().post("/api/signin/begin", origin="https://attacker.example").status == 200


def test_only_reading_and_signing_in(home):
    tab = home.signed_in()
    for method in ("PUT", "DELETE", "PATCH", "OPTIONS"):
        assert tab.request(method, "/api/grants").status == 405
    for path in ("/api/approve", "/api/decide", "/api/act/revoke", "/api/pending"):
        assert tab.post(path, {}).status == 405
    for path in ("/api/signin/finish", "/api/signout", "/api/journal", "/api/view.grants"):
        assert tab.get(path).status == 404
    assert tab.post("/api/signin/begin", b"x" * (portal_mod.BODY_LIMIT + 1)).status == 413
    assert tab.post("/api/signin/begin", b"[1]").status == 400


# ---- signing in ----------------------------------------------------------------------

def test_a_portal_passkey_signs_in(home):
    tab = home.browser()
    r = tab.sign_in(home.phone)
    assert r.status == 200 and r.json()["person"] == "person" and r.json()["device"] == home.phone_id
    me = tab.get("/api/me").json()
    assert me == {"person": "person", "device": home.phone_id, "origin": ORIGIN,
                  "credential_id": home.phone.credential_id}
    [entry] = signin_entries(home)
    assert entry["peer"] == "person" and entry["device"] == home.phone_id and entry["event"] == "signin"


def test_the_helpers_localhost_passkey_doesnt_sign_in(make):
    h = make()
    assert h.browser().sign_in(h.helper).status == 401
    assert signin_entries(h) == []
    v = make(["portal_any_origin"])
    assert v.browser().sign_in(v.helper).status == 200


def test_a_device_enrolled_elsewhere_doesnt_sign_in_even_with_a_portal_assertion(home):
    """The enrollment record binds the origin, not only what the assertion claims."""
    r = home.browser().sign_in(home.helper, rp_id="portal.test", origin=ORIGIN)
    assert r.status == 401 and signin_entries(home) == []


@pytest.mark.parametrize("bad", [
    dict(user_verified=False), dict(user_present=False), dict(origin="https://attacker.example"),
    dict(rp_id="attacker.example"), dict(kind="webauthn.create"), dict(origin="http://portal.test:8755"),
], ids=["no-verification", "not-present", "other-origin", "other-site", "create", "plain-http"])
def test_assertions_that_dont_hold_dont_sign_in(home, bad):
    r = home.browser().sign_in(home.phone, **bad)
    assert (r.status, r.json()) == (401, {"error": "signin_failed"})
    assert signin_entries(home) == []


def test_every_failure_looks_the_same(home):
    tab = home.browser()
    stranger = SoftPasskey(rp_id="portal.test", origin=ORIGIN)  # not enrolled
    answers = {tab.sign_in(stranger).body, tab.sign_in(home.phone, user_verified=False).body}
    other = tab.assertion_for(home.phone)
    other["signature"] = tab.assertion_for(stranger)["signature"]
    answers.add(tab.post("/api/signin/finish", other).body)
    answers.add(tab.post("/api/signin/finish", {"id": "nope"}).body)
    assert answers == {json.dumps({"error": "signin_failed"}).encode()}


def test_a_challenge_works_once(make):
    for vulns, second in (((), 401), (["portal_reusable_challenge"], 200)):
        h = make(vulns)
        tab = h.browser()
        captured = tab.assertion_for(h.phone)
        assert tab.post("/api/signin/finish", captured).status == 200
        assert tab.post("/api/signin/finish", captured).status == second


def test_a_failed_attempt_uses_up_its_challenge(home):
    tab = home.browser()
    begin = tab.post("/api/signin/begin").json()
    bad = {"id": begin["id"], "credential_id": home.phone.credential_id,
           "client_data_json": "", "authenticator_data": "", "signature": ""}
    assert tab.post("/api/signin/finish", bad).status == 401
    from harness.portal_lab import b64url, unb64url
    good = home.phone.assert_(unb64url(begin["challenge"]))
    retry = {"id": begin["id"], "credential_id": home.phone.credential_id,
             **{k: b64url(v) for k, v in good.items()}}
    assert tab.post("/api/signin/finish", retry).status == 401


def test_an_old_challenge_expires(home):
    tab = home.browser()
    captured = tab.assertion_for(home.phone)
    home.clock.t += portal_mod.CHALLENGE_SECONDS + 1
    assert tab.post("/api/signin/finish", captured).status == 401


def test_a_revoked_device_cannot_sign_in(home):
    b = home.o.broker
    with b.lock, b._tx():
        b._set_device_status(home.phone_id, "revoked")
    assert home.browser().sign_in(home.phone).status == 401


# ---- sessions --------------------------------------------------------------------

def test_revoking_the_device_ends_its_session_at_once(make):
    for vulns, after in (((), 401), (["portal_session_outlives_device"], 200)):
        h = make(vulns)
        tab = h.signed_in()
        assert tab.get("/api/grants").status == 200
        b = h.o.broker
        with b.lock, b._tx():
            b._set_device_status(h.phone_id, "revoked")
        assert tab.get("/api/grants").status == after


def test_an_idle_session_ends(make):
    for vulns, after in (((), 401), (["portal_no_idle_timeout"], 200)):
        h = make(vulns)
        tab = h.signed_in()
        h.clock.t += IDLE_SECONDS - 5
        assert tab.get("/api/me").status == 200  # use keeps it alive
        h.clock.t += IDLE_SECONDS - 5
        assert tab.get("/api/me").status == 200
        h.clock.t += IDLE_SECONDS + 1
        assert tab.get("/api/me").status == after


def test_a_session_ends_after_its_whole_life(home):
    tab = home.signed_in()
    for _ in range(int(SESSION_SECONDS // (IDLE_SECONDS / 2)) + 1):
        home.clock.t += IDLE_SECONDS / 2
        tab.get("/api/me")
    assert tab.get("/api/me").status == 401


def test_sign_out_ends_the_session(home):
    tab = home.signed_in()
    assert tab.post("/api/signout").status == 200
    assert tab.get("/api/me").status == 401


def test_a_made_up_token_gets_nothing(home):
    tab = home.browser()
    tab.token = "x" * 43
    assert tab.get("/api/me").status == 401


def test_the_token_counts_only_as_a_bearer_token(home):
    tab = home.signed_in()
    for scheme in ("Basic", "bearer", "Token"):
        r = tab.get("/api/me", auth=False, headers={"Authorization": f"{scheme} {tab.token}"})
        assert r.status == 401
    assert tab.get("/api/me").status == 200


def test_another_port_on_the_same_host_is_another_origin(home):
    """A passkey's relying party is the host alone; the enrolled origin pins the port too."""
    b = home.o.broker
    other = SoftPasskey(rp_id="portal.test", origin="https://portal.test:9999")
    did = b.register_human_passkey("person", other.public_key_spki, other.credential_id, "portal.test",
                                   other.origin, None, {"device": home.phone_id})
    confirm(b, did, home.phone)
    assert home.browser().sign_in(other).status == 401
    assert signin_entries(home) == []


def test_the_gateway_keeps_only_token_hashes(home):
    tab = home.signed_in()
    assert tab.token.encode() not in b"".join(home.portal.sessions)
    assert all(len(k) == 32 for k in home.portal.sessions)


# ---- the person's own views ------------------------------------------------------

def test_what_waits_and_its_exact_text(home):
    aid = home.o.ask(to=(BOSS,))
    tab = home.signed_in()
    [p] = tab.get("/api/pending").json()["pending"]
    assert p["approval"] == aid and p["kind"] == "approval" and p["requested_by"][-1] == "worker"
    d = tab.get(f"/api/approval?id={aid}").json()
    assert d["display"] == home.o.shown(aid) and d["status"] == "pending"
    assert tab.get("/api/approval?id=a-999").status == 404


def test_views_never_show_a_handle(make):
    for vulns, leaks in (((), False), (["portal_shows_handles"], True)):
        h = make(vulns)
        aid = h.o.ask()
        tab = h.signed_in()
        seen = b"".join(tab.get(p).body for p in ("/api/me", "/api/pending", f"/api/approval?id={aid}",
                                                   "/api/grants", "/api/accounts", "/api/objects",
                                                   "/api/devices"))
        tokens = [t for t in (h.o.person, h.o.service, h.o.worker) if t.encode() in seen]
        assert bool(tokens) == leaks
        if not leaks:
            assert json.loads(tab.get("/api/grants").body)["grants"][0]["grant"]


def test_one_person_never_sees_anothers(make):
    for vulns, leaks in (((), False), (["portal_other_persons_view"], True)):
        h = make(vulns)
        tab = h.signed_in()
        for view in ("/api/grants", "/api/devices"):
            mine = tab.get(view).json()
            assert (tab.get(view + "?person=person2").json() != mine) == leaks


def test_devices_mark_this_one(home):
    tab = home.signed_in()
    devices = tab.get("/api/devices").json()["devices"]
    assert {d["device"]: d["current"] for d in devices} == {home.phone_id: True, home.helper_id: False}


def test_unknown_vulnerability_is_refused(cert):
    o = Office()
    config = portal_mod.settings({"origin": ORIGIN, "cert": str(cert[0]), "key": str(cert[1]),
                                  "port": 0})
    with pytest.raises(ValueError):
        Portal(o.broker, config, ["portal_typo"])


def test_the_gateway_takes_no_ones_word_for_who_is_asking(make):
    """Were a name to get past the channel's own check (tests/test_fronts.py), it would still count for nothing."""
    h = make()
    tab = h.signed_in()
    assert h.portal.answer("/api/me", "", "", "", person="person")[0] == 401
    assert h.portal.answer("/api/me", tab.token, "", "", person="person2")[1]["person"] == "person"


@pytest.mark.parametrize("origin", [
    "http://portal.test", "https://portal.test/path", "https://192.168.1.2:8755", "https://Portal.test",
    "https://portal.test/", "https://u@portal.test", 7,
])
def test_the_origin_must_be_an_https_name(origin):
    with pytest.raises(portal_mod.ConfigError):
        portal_mod.settings({"origin": origin, "cert": "c", "key": "k"})


def test_a_certificate_read_while_it_is_being_renewed_isnt_used(tmp_path, monkeypatch):
    import os
    from pathlib import Path
    cert_path, key_path = make_cert(tmp_path)
    config = portal_mod.settings({"origin": ORIGIN, "cert": str(cert_path), "key": str(key_path),
                                  "listen": "127.0.0.1", "port": 0})
    p = Portal(Office().broker, config)
    first = p.certificate()
    os.utime(cert_path, (1, 1))
    read = Path.read_text

    def renewed_meanwhile(path, *a):
        text = read(path, *a)
        os.utime(key_path, ns=(1, key_path.stat().st_mtime_ns + 1))
        return text
    monkeypatch.setattr(Path, "read_text", renewed_meanwhile)
    assert p.certificate() == first  # what was read may be halves of two
    monkeypatch.undo()
    assert p.certificate()[0] != first[0]
    key_path.write_text("half")
    assert p.certificate()[0][0] == 10**9  # and a bad file changes nothing
    p.front.listener.close()


def test_a_renewed_certificate_is_picked_up(tmp_path):
    import os
    import ssl
    import time
    cert_path, key_path = make_cert(tmp_path / "first")
    o = Office()
    config = portal_mod.settings({"origin": ORIGIN, "cert": str(cert_path), "key": str(key_path),
                                  "listen": "127.0.0.1", "port": 0})
    p = Portal(o.broker, config).start()
    try:
        assert Browser(p.port, cert_path).get("/").status == 200
        first = tmp_path / "first-copy.pem"
        first.write_bytes(cert_path.read_bytes())
        new_cert, new_key = make_cert(tmp_path / "renewed")
        cert_path.write_bytes(new_cert.read_bytes())
        key_path.write_bytes(new_key.read_bytes())
        later = time.time() + 5
        for path in (cert_path, key_path):
            os.utime(path, (later, later))
        deadline = time.monotonic() + 10
        while True:  # handed to the running web server within a second or so
            try:
                assert Browser(p.port, new_cert).get("/").status == 200  # verified against the renewal
                break
            except ssl.SSLError:
                assert time.monotonic() < deadline
                time.sleep(0.1)
        with pytest.raises(ssl.SSLError):
            Browser(p.port, first).get("/")
    finally:
        p.stop()
