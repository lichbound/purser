"""The operator's view of every person's devices (D33-C4, step 51): status, never keys."""

import hashlib

from harness.soft_passkey import SoftPasskey
from purser import operator_views as views
from purser.broker import ENROLL_SECONDS
from purser.remote import person_message

from test_approval import Office

ORIGIN = "https://portal.test:8755"


def act(b, passkey, action, target, peer="person"):
    c = b.person_challenge(peer, action, target)
    message = person_message(peer, c["nonce"], action, c["target"])
    return b.person_act(peer, c["nonce"], None, passkey.assert_(hashlib.sha256(message).digest()))


def with_phone(vulns=()):
    o = Office(vulns=vulns, keyless=("person",))
    b = o.broker
    phone = SoftPasskey(rp_id="portal.test", origin=ORIGIN)
    phone_id = b.register_human_passkey("person", phone.public_key_spki, phone.credential_id, "portal.test", ORIGIN)
    return o, b, phone, phone_id


def shown(b, vulns=()):
    return {d["device"]: d for d in views.devices(b, vulns)["devices"]}


def test_statuses_as_the_person_would_see_them():
    o, b, phone, phone_id = with_phone()
    laptop = SoftPasskey()
    laptop_id = b.register_human_passkey("person", laptop.public_key_spki, laptop.credential_id, "localhost",
                                         laptop.origin, None, {"device": phone_id})
    assert shown(b)[laptop_id]["status"] == "pending"
    o.clock.advance(ENROLL_SECONDS + 1)
    assert shown(b)[laptop_id]["status"] == "expired"
    assert shown(b)[phone_id] == {"device": phone_id, "person": "person", "kind": "webauthn", "status": "active",
                                  "added_by": "operator", "where": "portal"}
    assert shown(b)[laptop_id]["where"] == "helper"


def test_a_revocation_shows_even_when_only_remembered():
    o, b, phone, phone_id = with_phone(["forget_revocations"])
    other = SoftPasskey(rp_id="portal.test", origin=ORIGIN)
    other_id = b.register_human_passkey("person", other.public_key_spki, other.credential_id, "portal.test",
                                        ORIGIN, None, {"device": phone_id})
    act(b, phone, "confirm_device", other_id)
    act(b, phone, "revoke_device", other_id)
    assert shown(b)[other_id]["status"] == "revoked"


def test_never_a_key_or_credential_unless_broken():
    o, b, phone, phone_id = with_phone()
    assert "credential_id" not in shown(b)[phone_id] and "key" not in shown(b)[phone_id]
    leaked = shown(b, {"pane_shows_device_keys"})[phone_id]
    assert leaked["credential_id"] == phone.credential_id
