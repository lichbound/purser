"""A person's key as a passkey on their own device (WebAuthn, ES256)."""

import hashlib

import pytest

from harness.soft_passkey import SoftPasskey
from purser import display
from purser.broker import Denied
from purser.remote import approval_message
from purser.webauthn import check_assertion

from test_approval import BOSS, Office


@pytest.fixture
def o():
    office = Office(keyless=("person",))
    office.passkey = SoftPasskey()
    office.broker.register_human_passkey("person", office.passkey.public_key_spki,
                                         office.passkey.credential_id, "localhost",
                                         "http://localhost:8790")
    return office


def challenge_for(o, aid, approve=True, shown=None):
    row = o.broker._approval(aid)
    digest = display.digest(shown if shown is not None else o.shown(aid))
    return hashlib.sha256(approval_message(aid, row["op"], row["fingerprint"], digest,
                                           approve)).digest(), digest


def decide_with(o, aid, assertion, digest, approve=True):
    return o.broker.approval_decide("person", o.person, aid, approve, None, digest, assertion)


def denied(fn, *a, **kw):
    with pytest.raises(Denied) as exc:
        fn(*a, **kw)
    return exc.value.reason


def test_a_passkey_approves_and_the_mail_goes(o):
    aid = o.ask(to=(BOSS,))
    challenge, digest = challenge_for(o, aid)
    assert decide_with(o, aid, o.passkey.assert_(challenge), digest) == {"status": "approved"}
    assert o.send(aid) == "accepted"


@pytest.mark.parametrize("bad", [
    dict(user_verified=False), dict(user_present=False),
    dict(origin="http://evil.example"), dict(rp_id="evil.example"), dict(kind="webauthn.create"),
], ids=["no-fingerprint", "not-present", "other-origin", "other-site", "create-not-get"])
def test_assertions_that_dont_hold_are_refused(o, bad):
    aid = o.ask()
    challenge, digest = challenge_for(o, aid)
    assert denied(decide_with, o, aid, o.passkey.assert_(challenge, **bad), digest) == "bad_signature"
    assert o.broker._approval(aid)["status"] == "pending"


def test_an_assertion_for_another_decision_is_refused(o):
    first, second = o.ask(), o.ask()
    challenge, _ = challenge_for(o, first)
    _, digest = challenge_for(o, second)
    assert denied(decide_with, o, second, o.passkey.assert_(challenge), digest) == "bad_signature"
    decline, digest = challenge_for(o, second, approve=False)
    assert denied(decide_with, o, second, o.passkey.assert_(decline), digest,
                  approve=True) == "bad_signature"


def test_another_devices_passkey_is_refused(o):
    aid = o.ask()
    challenge, digest = challenge_for(o, aid)
    assert denied(decide_with, o, aid, SoftPasskey().assert_(challenge), digest) == "bad_signature"


def test_an_ed25519_signature_doesnt_count_for_a_passkey_person(o):
    aid = o.ask()
    _, digest = challenge_for(o, aid)
    assert denied(o.broker.approval_decide, "person", o.person, aid, True, b"x" * 64,
                  digest) == "bad_signature"


def test_the_checker_names_each_failure():
    pk = SoftPasskey()
    c = b"challenge"
    good = pk.assert_(c)
    assert check_assertion(pk.public_key_spki, "localhost", pk.origin, c, **good) is None
    assert check_assertion(pk.public_key_spki, "localhost", pk.origin, b"other", **good) == "challenge differs"
    assert check_assertion(pk.public_key_spki, "localhost", pk.origin, c,
                           **pk.assert_(c, user_verified=False)) == "user not verified"
    tampered = dict(good, signature=good["signature"][:-2] + b"\x00\x00")
    assert check_assertion(pk.public_key_spki, "localhost", pk.origin, c, **tampered) is not None


def test_pending_lists_what_waits_on_this_person(o):
    first, second = o.ask(), o.ask(body="Second.")
    pending = o.broker.approval_pending("person", o.person)
    assert {p["approval"] for p in pending} == {first, second}
    assert pending[0]["requested_by"] == ["person", "service", "worker"]
    assert o.broker.approval_pending("person2", o.person2) == []  # not their delegate
    with pytest.raises(Denied):
        o.broker.approval_pending("service", o.service)  # agents don't get a queue
