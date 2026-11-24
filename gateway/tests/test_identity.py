"""People, their devices, and recovery (D20): durable, signed, and slow to take over.

A person's first key may come from the operator. Every later key needs a
signed action on one of the person's active devices, or recovery: the
operator starts it, it waits 72 hours of elapsed time, and any of the
person's devices can cancel it.
"""

import base64
import hashlib

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from harness.soft_passkey import SoftPasskey
from purser import display
from purser.broker import RECOVERY_VALID, RECOVERY_WAIT, Broker, Denied
from purser.clock import VirtualClock
from purser.journal import Journal
from purser.receiver import FakeReceiver
from purser.remote import approval_message, person_message
from purser.store import VersionedStore

ACCT, BOSS = "acct@firm.example", "boss@firm.example"
DAYS = 24 * 3600.0


def raw(key) -> bytes:
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def denied(fn, *a, **kw):
    with pytest.raises(Denied) as exc:
        fn(*a, **kw)
    return exc.value.reason


class Home:
    """Matt, with a key on his laptop, delegating to an agent; state in a file."""

    def __init__(self, path, vulns=()):
        self.path, self.vulns = path, vulns
        self.clock = VirtualClock()
        self.open()
        self.laptop = Ed25519PrivateKey.generate()
        self.laptop_id = self.b.register_human("matt", raw(self.laptop))
        self.b.register_peer("agent")
        self.matt = self.b.issue_root("matt", ops={"send", "derive"}, recipients={ACCT, BOSS},
                                      expires_in=30 * DAYS, pools={"policy:matt": 10})
        self.agent = self.b.derive("matt", self.matt, for_peer="agent", ops={"send"},
                                   recipients={ACCT}, expires_in=30 * DAYS)

    def open(self):
        self.receiver = FakeReceiver()
        self.b = Broker(VersionedStore(), self.receiver, self.clock, Journal(),
                        vulnerabilities=self.vulns, db_path=self.path)

    def restart(self):
        """A new broker on the same database: what a crash and restart leaves."""
        self.b.db.close()
        self.clock = VirtualClock()
        self.open()
        self.b.register_peer("agent")

    def act(self, action, target="", key=None, passkey=None, peer="matt"):
        """Start an action and sign it on a device: Ed25519 `key` or a passkey."""
        c = self.b.person_challenge(peer, action, target)
        message = person_message(peer, c["nonce"], action, c["target"])
        if passkey is not None:
            return self.b.person_act(peer, c["nonce"], None,
                                     passkey.assert_(hashlib.sha256(message).digest()))
        return self.b.person_act(peer, c["nonce"], (key or self.laptop).sign(message))

    def add_passkey(self, authority=None, confirm=True):
        """A new passkey device. Under a device's window it's pending until Matt confirms
        it on his laptop (D33-C1); `confirm=False` leaves it pending."""
        pk = SoftPasskey()
        did = self.b.register_human_passkey("matt", pk.public_key_spki, pk.credential_id,
                                            "localhost", pk.origin, None, authority)
        if confirm and authority and "device" in authority and self.b.device_status(did)["status"] == "pending":
            self.act("confirm_device", did)
        return pk, did

    def ask(self, body="Hello."):
        return self.b.approval_request("agent", self.agent, "dispatch.send",
                                       {"recipient": BOSS, "body": body.encode()})["approval"]

    def decide(self, aid, key=None, approve=True):
        shown = self.b.approval_show("matt", self.matt, aid)
        digest = display.digest(shown["display"])
        sig = (key or self.laptop).sign(approval_message(aid, shown["op"], shown["fingerprint"],
                                                         digest, approve))
        return self.b.approval_decide("matt", self.matt, aid, approve, sig, digest)

    def send(self, aid, body="Hello.", idem="s-1"):
        return self.b.send("agent", self.agent, BOSS, body.encode(), idem, approval=aid)


@pytest.fixture
def make(tmp_path):
    return lambda vulns=(): Home(tmp_path / "broker.db", vulns)


@pytest.fixture
def h(make):
    return make()


# ---- durable ---------------------------------------------------------------------

def test_people_devices_and_sessions_survive_a_restart(h):
    h.b.register_session("remote-agent", b"k" * 32)
    pair = h.act("pair")
    pk, phone = h.add_passkey(pair["authority"])
    h.restart()
    assert h.b._is_person("matt")
    assert [d["device"] for d in h.b.device_list("matt")["devices"]] == [h.laptop_id, phone]
    assert h.b.session_keys("remote-agent") == [(None, b"k" * 32)]
    aid = h.ask()
    assert h.decide(aid)["status"] == "approved"  # the laptop's key still decides
    assert h.send(aid) == "accepted"


@pytest.mark.parametrize("vulns, stays", [((), True), (("forget_revocations",), False)],
                         ids=["real", "forget_revocations"])
def test_a_revoked_device_stays_revoked_after_a_restart(make, vulns, stays):
    h = make(vulns)
    pk, phone = h.add_passkey(h.act("pair")["authority"])
    h.act("revoke_device", h.laptop_id, passkey=pk)  # the laptop was stolen
    h.restart()
    aid = h.ask()
    if stays:
        assert denied(h.decide, aid) == "bad_signature"
    else:
        assert h.decide(aid)["status"] == "approved"  # the thief's key works again


def test_derive_to_a_remote_session_after_a_restart(h):
    h.b.register_session("remote-agent", b"k" * 32)
    h.restart()
    assert h.b.derive("matt", h.matt, for_peer="remote-agent", ops={"send"},
                      recipients={ACCT}, expires_in=60)


# ---- the operator's limits (D20) ------------------------------------------------

@pytest.mark.parametrize("vulns, blocked", [((), True), (("no_recovery_wait",), False)],
                         ids=["real", "no_recovery_wait"])
def test_the_operator_cant_add_a_key_to_an_enrolled_person(make, vulns, blocked):
    h = make(vulns)
    thief = Ed25519PrivateKey.generate()
    if blocked:
        assert denied(h.b.register_human, "matt", raw(thief)) == "recovery_required"
        assert denied(h.add_passkey) == "recovery_required"
        assert h.b.begin_enrollment("matt")["status"] == "waiting"
    else:
        h.b.register_human("matt", raw(thief))
        aid = h.ask()
        assert h.decide(aid, key=thief)["status"] == "approved"


def test_a_first_key_is_enrolled_at_once(h):
    assert h.b.begin_enrollment("newcomer") == {"status": "open", "authority": None}
    h.b.register_human("newcomer", raw(Ed25519PrivateKey.generate()))
    assert h.b.begin_enrollment("newcomer")["status"] == "waiting"


def test_revoking_everything_doesnt_reopen_first_enrollment(h):
    h.b.revoke_human_key("matt")
    assert denied(h.add_passkey) == "recovery_required"


# ---- recovery ----------------------------------------------------------------------

def test_recovery_waits_then_enrolls(h):
    h.b.revoke_human_key("matt")  # the laptop is lost
    start = h.b.begin_enrollment("matt")
    assert start["status"] == "waiting" and start["ready_in"] == RECOVERY_WAIT
    rid = start["recovery"]
    assert denied(h.add_passkey, {"recovery": rid}) == "recovery_waiting"

    h.clock.advance(RECOVERY_WAIT - 60)
    again = h.b.begin_enrollment("matt")
    assert again == {"status": "waiting", "recovery": rid, "ready_in": 60}

    h.clock.advance(60)
    ready = h.b.begin_enrollment("matt")
    assert ready["status"] == "ready" and ready["authority"] == {"recovery": rid}
    pk, phone = h.add_passkey(ready["authority"])
    assert h.b.device_list("matt")["devices"][-1]["added_by"] == f"recovery:{rid}"
    assert denied(h.add_passkey, {"recovery": rid}) == "recovery_closed"  # used once


def test_recovery_survives_a_restart_without_restarting_the_wait(h):
    rid = h.b.begin_enrollment("matt")["recovery"]
    h.clock.advance(RECOVERY_WAIT / 2)
    h.restart()
    assert h.b.begin_enrollment("matt") == {"status": "waiting", "recovery": rid,
                                             "ready_in": RECOVERY_WAIT / 2}


def test_any_device_can_cancel_a_recovery(h):
    rid = h.b.begin_enrollment("matt")["recovery"]
    assert "recoveries" in h.b.device_list("matt")
    assert [r["recovery"] for r in h.b.device_list("matt")["recoveries"]] == [rid]
    h.act("cancel_recovery", rid)
    h.clock.advance(RECOVERY_WAIT)
    assert denied(h.add_passkey, {"recovery": rid}) == "recovery_closed"
    fresh = h.b.begin_enrollment("matt")  # the operator can try again, from the start
    assert fresh["status"] == "waiting" and fresh["recovery"] != rid


def test_a_recovery_cancelled_after_it_was_ready_cant_enroll(h):
    rid = h.b.begin_enrollment("matt")["recovery"]
    h.clock.advance(RECOVERY_WAIT)
    authority = h.b.begin_enrollment("matt")["authority"]
    h.act("cancel_recovery", rid)  # the pairing window may still be open
    assert denied(h.add_passkey, authority) == "recovery_closed"


def test_a_ready_recovery_lapses(h):
    rid = h.b.begin_enrollment("matt")["recovery"]
    h.clock.advance(RECOVERY_WAIT + RECOVERY_VALID)
    assert denied(h.add_passkey, {"recovery": rid}) == "recovery_expired"
    assert h.b.begin_enrollment("matt")["recovery"] != rid


def test_recovery_doesnt_complete_on_an_uncertain_clock(h):
    rid = h.b.begin_enrollment("matt")["recovery"]
    h.clock.advance(RECOVERY_WAIT)
    h.clock.certain = False
    assert h.b.begin_enrollment("matt")["status"] == "clock_uncertain"
    assert denied(h.add_passkey, {"recovery": rid}) == "clock_uncertain"


# ---- actions signed on a device ---------------------------------------------------

def test_a_device_adds_a_device(h):
    result = h.act("pair")
    assert result["authority"] == {"device": h.laptop_id}
    pk, phone = h.add_passkey(result["authority"])
    assert h.b.device_list("matt")["devices"][-1] == {
        "device": phone, "kind": "webauthn", "added_by": h.laptop_id, "status": "active",
        "current": False}


def test_a_device_removed_since_cant_authorize_a_pairing(h):
    pk, phone = h.add_passkey(h.act("pair")["authority"])
    authority = h.act("pair", passkey=pk)["authority"]
    h.act("revoke_device", phone)  # from the laptop
    assert denied(h.add_passkey, authority) == "device_revoked"


@pytest.mark.parametrize("vulns, blocked", [((), True), (("unsigned_person_action",), False)],
                         ids=["real", "unsigned_person_action"])
def test_an_unsigned_action_is_refused(make, vulns, blocked):
    """A stolen session key reaches the person's surface, but not their keys."""
    h = make(vulns)
    c = h.b.person_challenge("matt", "pair")
    if blocked:
        assert denied(h.b.person_act, "matt", c["nonce"], b"x" * 64) == "bad_signature"
        assert denied(h.b.person_act, "matt", c["nonce"],
                      Ed25519PrivateKey.generate().sign(b"anything")) == "bad_signature"
    else:
        authority = h.b.person_act("matt", c["nonce"], b"x" * 64)["authority"]
        h.add_passkey(authority)  # the attacker's own device, now Matt's
        assert len(h.b.device_list("matt")["devices"]) == 2


def test_a_signature_is_for_one_action_and_target(h):
    pk, phone = h.add_passkey(h.act("pair")["authority"])
    c = h.b.person_challenge("matt", "revoke_device", phone)
    for wrong in (person_message("matt", c["nonce"], "revoke_device", h.laptop_id),
                  person_message("matt", c["nonce"], "pair", ""),
                  person_message("someone", c["nonce"], "revoke_device", phone)):
        assert denied(h.b.person_act, "matt", c["nonce"], h.laptop.sign(wrong)) == "bad_signature"
    ok = h.laptop.sign(person_message("matt", c["nonce"], "revoke_device", phone))
    h.b.person_act("matt", c["nonce"], ok)
    assert denied(h.b.person_act, "matt", c["nonce"], ok) == "action_used"


def test_an_action_expires(h):
    c = h.b.person_challenge("matt", "pair")
    h.clock.advance(301)
    sig = h.laptop.sign(person_message("matt", c["nonce"], "pair", ""))
    assert denied(h.b.person_act, "matt", c["nonce"], sig) == "action_expired"


def test_agents_and_strangers_have_no_device_actions(h):
    assert denied(h.b.person_challenge, "agent", "pair") == "not_a_person"
    assert denied(h.b.device_list, "agent") == "not_a_person"
    h.b.register_human("other", raw(Ed25519PrivateKey.generate()))
    assert denied(h.b.person_challenge, "other", "revoke_device", h.laptop_id) == "unknown_device"
    c = h.b.person_challenge("matt", "pair")
    assert denied(h.b.person_act, "other", c["nonce"], b"x" * 64) == "unknown_action"


def test_removing_a_device_voids_only_what_it_approved(h):
    pk, phone = h.add_passkey(h.act("pair")["authority"])
    by_laptop, by_phone = h.ask("From the laptop."), h.ask("From the phone.")
    h.decide(by_laptop)
    shown = h.b.approval_show("matt", h.matt, by_phone)
    digest = display.digest(shown["display"])
    message = approval_message(by_phone, shown["op"], shown["fingerprint"], digest, True)
    h.b.approval_decide("matt", h.matt, by_phone, True, None, digest,
                        pk.assert_(hashlib.sha256(message).digest()))

    assert h.act("revoke_device", phone)["voided"] == 1  # the phone was lost
    assert denied(h.send, by_phone, "From the phone.", "s-2") == "not_approved"
    assert h.send(by_laptop, "From the laptop.") == "accepted"


def test_replacing_a_key_retires_the_old_one(h):
    new = Ed25519PrivateKey.generate()
    result = h.act("replace_key", base64.b64encode(raw(new)).decode())
    aid = h.ask()
    assert denied(h.decide, aid) == "bad_signature"
    assert h.decide(aid, key=new)["status"] == "approved"
    statuses = {d["device"]: d["status"] for d in h.b.device_list("matt")["devices"]}
    assert statuses == {h.laptop_id: "retired", result["new_device"]: "active"}
