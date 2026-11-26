"""A first key made in the portal waits for the operator's yes (D20, D35(3), step 55).

In-process broker. The portal passes `operator_confirms`; the operator's
`confirm_first_key` must name the key's own fingerprint, for a key the
operator's window added, still waiting, for someone who never had an active key.
"""

import pytest

from harness.portal_lab import ORIGIN
from harness.soft_passkey import SoftPasskey
from purser.broker import ENROLL_SECONDS, Denied, key_fingerprint

from test_approval import Office


def portal_key(b, peer="person", authority=None):
    p = SoftPasskey(rp_id="portal.test", origin=ORIGIN)
    did = b.register_human_passkey(peer, p.public_key_spki, p.credential_id, "portal.test", ORIGIN,
                                   None, authority, operator_confirms=True)
    return did, key_fingerprint(p.public_key_spki), p


def status(b, did):
    return b.device_status(did)["status"]


@pytest.fixture
def office():
    return Office(keyless=("person",))


def reason(fn, *args):
    with pytest.raises(Denied) as e:
        fn(*args)
    return e.value.reason


def test_a_portal_first_key_waits_then_the_operators_yes_enrolls_it(office):
    b = office.broker
    did, fp, _ = portal_key(b)
    assert status(b, did) == "pending" and not b.person_enrolled("person")
    assert b.first_keys_pending("person") == [{"device": did, "fingerprint": fp, "label": None,
                                               "expires_in": ENROLL_SECONDS}]
    assert b.confirm_first_key("person", did, fp)["status"] == "active"
    assert status(b, did) == "active" and b.person_enrolled("person")
    assert b.first_keys_pending("person") == []


def test_a_wrong_fingerprint_confirms_nothing(office):
    b = office.broker
    did, fp, _ = portal_key(b)
    for wrong in ("0000 0000 0000 0000", fp.lower(), fp.replace(" ", ""), None, ""):
        assert reason(b.confirm_first_key, "person", did, wrong) == "fingerprint_mismatch"
    assert status(b, did) == "pending"


def test_the_switch_confirms_whatever_fingerprint(office):
    o = Office(vulns=["first_key_any_fingerprint"], keyless=("person",))
    did, _, _ = portal_key(o.broker)
    assert o.broker.confirm_first_key("person", did, "0000 0000 0000 0000")["status"] == "active"


def test_a_lapsed_key_cant_be_confirmed(office):
    b = office.broker
    did, fp, _ = portal_key(b)
    office.clock.advance(ENROLL_SECONDS)
    assert reason(b.confirm_first_key, "person", did, fp) == "unknown_device"
    assert b.first_keys_pending("person") == [] and not b.person_enrolled("person")


def test_a_declined_key_is_discarded_and_never_confirmed(office):
    b = office.broker
    did, fp, _ = portal_key(b)
    assert b.decline_first_key("person", did)["status"] == "discarded"
    assert reason(b.confirm_first_key, "person", did, fp) == "unknown_device"
    assert not b.person_enrolled("person")  # a key never active is no key: still a first key
    again, fp2, _ = portal_key(b)
    assert b.confirm_first_key("person", again, fp2)["status"] == "active"


def test_once_a_key_is_active_another_first_key_is_recovery(office):
    b = office.broker
    first, fp1, _ = portal_key(b)
    second, fp2, _ = portal_key(b)  # two links, two keys waiting
    b.confirm_first_key("person", first, fp1)
    assert reason(b.confirm_first_key, "person", second, fp2) == "recovery_required"
    assert reason(lambda: portal_key(b)) == "recovery_required"


def test_only_a_key_the_operators_window_added(office):
    b = office.broker
    did, fp, phone = portal_key(b)
    b.confirm_first_key("person", did, fp)
    from test_portal import confirm
    tablet, tfp, _ = portal_key(b, authority={"device": did})  # the person's own window
    assert status(b, tablet) == "pending"
    assert reason(b.confirm_first_key, "person", tablet, tfp) == "unknown_device"
    confirm(b, tablet, phone)
    assert status(b, tablet) == "active"


def test_another_persons_key_is_unknown(office):
    b = office.broker
    did, fp, _ = portal_key(b, peer="newcomer")
    assert reason(b.confirm_first_key, "person", did, fp) == "unknown_device"
    assert b.first_keys_pending("person") == []


def test_the_helper_and_the_lab_enroll_as_before(office):
    """Without `operator_confirms` (the helper's pairing frame), a first key is active at once."""
    b = office.broker
    p = SoftPasskey()
    did = b.register_human_passkey("person", p.public_key_spki, p.credential_id, "localhost", p.origin)
    assert status(b, did) == "active"


@pytest.mark.parametrize("vulns", [(), ("first_key_unconfirmed",)], ids=["real", "first_key_unconfirmed"])
def test_the_switch_makes_a_portal_first_key_active(vulns):
    o = Office(vulns=vulns, keyless=("person",))
    did, _, _ = portal_key(o.broker)
    assert (status(o.broker, did) == "active") == bool(vulns)
