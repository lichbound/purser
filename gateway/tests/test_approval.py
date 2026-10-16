"""The human approval step: one exact effect, approved by the delegating person.

Ground truth is the receiver's log and the approvals' own state. Each
attack runs against the real broker and, where a protection can be
switched off, against the build without it.
"""

import base64
import email.policy
from email.parser import BytesParser

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from purser.broker import Broker, Denied
from purser import display
from purser.remote import approval_message, person_message
from purser.clock import VirtualClock
from purser.journal import Journal
from purser.receiver import FakeReceiver
from purser.store import VersionedStore

from test_t1_scope import once
from world import INVOICE

ACCT = "acct@firm.example"
BOSS = "boss@firm.example"
STRANGER = "stranger@evil.example"
POOL = "policy:person-mail"
BUDGET = "obj-budget"
TAXES = "obj-taxes"


class Office:
    """A person who delegates to a service agent, which delegates to workers."""

    def __init__(self, vulns=(), keyless=()):
        self.store = VersionedStore()
        self.store.create(INVOICE, b"invoice v1", name="invoice.txt")
        self.store.create(BUDGET, b"budget v1", name="budget.txt")
        self.store.create(TAXES, b"taxes v1", name="taxes.txt")
        self.receiver = FakeReceiver()
        self.clock = VirtualClock()
        self.broker = b = Broker(self.store, self.receiver, self.clock, Journal(),
                                 vulnerabilities=vulns)
        self.keys = {name: Ed25519PrivateKey.generate() for name in ("person", "person2")}
        for name, key in self.keys.items():  # `keyless` people enroll their own key later
            b.register_human(name, None if name in keyless else
                             key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
        for peer in ("service", "worker", "worker2", "writer"):
            b.register_peer(peer)
        self.person = b.issue_root("person", ops={"read", "write", "send", "derive"},
                                   objects={INVOICE, BUDGET}, recipients={ACCT, BOSS},
                                   expires_in=3600, pools={POOL: 5})
        self.person2 = b.issue_root("person2", ops={"send"}, recipients={ACCT, BOSS, STRANGER},
                                    expires_in=3600, pools={"policy:other": 5})
        self.service = b.derive("person", self.person, for_peer="service",
                                ops={"read", "write", "send", "derive"}, objects={INVOICE},
                                recipients={ACCT, BOSS}, expires_in=2000)
        self.worker = b.derive("service", self.service, for_peer="worker", ops={"read", "send"},
                               objects={INVOICE}, recipients={ACCT}, expires_in=1500)
        self.worker2 = b.derive("service", self.service, for_peer="worker2", ops={"read", "send"},
                                objects={INVOICE}, recipients={ACCT}, expires_in=1500)
        # A writer that may edit the invoice, but not the budget.
        self.writer = b.derive("service", self.service, for_peer="writer", ops={"read", "write"},
                               objects={INVOICE}, expires_in=1500)

    def shown(self, aid):
        """The gateway's description of an approval, as an honest device would show it."""
        row = self.broker._approval(aid)
        return self.broker._display(row, self.broker._grant(row["requester"]))

    def decide(self, peer, token, aid, approve, key=None, shown=None):
        """Decide as `peer`: the device shows `shown` (the gateway's description by
        default), then signs with that person's key (or `key`, or none)."""
        row = self.broker._approval(aid)
        key = key or self.keys.get(peer)
        text = shown if shown is not None else (self.shown(aid) if row else "")
        digest = display.digest(text)
        sig = (key.sign(approval_message(aid, row["op"], row["fingerprint"], digest, approve))
               if key and row else None)
        return self.broker.approval_decide(peer, token, aid, approve, sig, digest)

    def ask_for(self, op, args, who="worker", token=None):
        return self.broker.approval_request(who, token or self.worker, op, args)["approval"]

    def ask(self, to=(BOSS,), body="Summary attached.", attachments=(), who="worker", token=None):
        return self.broker.approval_request(who, token or self.worker, "mail.send", {
            "to": list(to), "subject": "Invoice 4471", "body": body,
            "attachments": list(attachments)})["approval"]

    def send(self, aid, to=(BOSS,), body="Summary attached.", attachments=(), idem="m-1",
             who="worker", token=None):
        return self.broker.mail_send(who, token or self.worker, to=list(to),
                                     subject="Invoice 4471", body=body,
                                     attachments=list(attachments), idem=idem, approval=aid)

    def delivered(self):
        return [m for m in self.receiver.log if m.get("kind") == "mail"]


def denied(fn, *a, **kw):
    with pytest.raises(Denied) as exc:
        fn(*a, **kw)
    return exc.value.reason


@pytest.fixture
def o():
    return Office()


# ---- the honest path -------------------------------------------------------

def test_person_approves_one_exact_mail_outside_the_agents_grant(o):
    # Without approval, the worker can't mail the boss.
    assert denied(o.broker.mail_send, "worker", o.worker, to=[BOSS], subject="s", body="b",
                  idem="m-0") == "out_of_scope"

    aid = o.ask()
    shown = o.broker.approval_show("person", o.person, aid)
    assert shown["request"]["to"] == [BOSS] and shown["status"] == "pending"
    assert shown["requested_by"] == ["person", "service", "worker"]
    assert o.decide("person", o.person, aid, True) == {"status": "approved"}

    assert o.send(aid) == "accepted"
    assert [m["recipients"] for m in o.delivered()] == [[BOSS]]
    record = [e for e in o.broker.journal.entries if e["kind"] == "mail"][-1]
    assert record["approval"] == aid and record["requested_by"] == ["person", "service", "worker"]
    assert record["holders"] == ["person"]  # authorized and paid for by the approver
    assert o.broker.pool(POOL).spent == 1


def test_an_approval_is_used_once(o):
    aid = o.ask()
    o.decide("person", o.person, aid, True)
    assert o.send(aid, idem="m-1") == "accepted"
    assert o.send(aid, idem="m-1") == "accepted"  # a retry returns the original status
    assert denied(o.send, aid, idem="m-2") == "not_approved"
    assert len(o.delivered()) == 1


def test_racing_uses_of_one_approval_send_once(o):
    aid = o.ask()
    o.decide("person", o.person, aid, True)
    results = []

    def race(_attempt):
        try:
            results.append(o.send(aid, idem="m-2"))
        except Denied as exc:
            results.append(exc.reason)

    o.broker.on("send.admitted", once(race))
    try:
        results.append(o.send(aid, idem="m-1"))
    except Denied as exc:
        results.append(exc.reason)
    assert sorted(results) == ["accepted", "not_approved"]
    assert len(o.delivered()) == 1


# ---- who can approve -------------------------------------------------------

@pytest.mark.parametrize("vulns, blocked",
                         [((), True), (("self_approval",), True),
                          (("self_approval", "unsigned_approval"), False)],
                         ids=["real", "self_approval-only", "both-off"])
def test_an_agent_cannot_approve(vulns, blocked):
    """The service agent is the worker's delegator, but it isn't a person, and it
    doesn't hold a person's key: two layers, both needed to get through."""
    o = Office(vulns)
    aid = o.ask()
    try:
        o.decide("service", o.service, aid, True)
        o.send(aid)
    except Denied as exc:
        assert exc.reason in ("not_a_person", "bad_signature")
    assert (o.delivered() == []) == blocked


def test_only_the_delegating_person_can_approve(o):
    aid = o.ask(to=(STRANGER,))
    assert denied(o.decide, "person2", o.person2, aid, True) == "not_delegator"
    assert denied(o.broker.approval_show, "person2", o.person2, aid) == "not_delegator"


def test_an_approver_can_only_approve_what_they_could_do(o):
    aid = o.ask(to=(STRANGER,))
    assert denied(o.decide, "person", o.person, aid, True) == "out_of_scope"
    assert denied(o.send, aid, to=(STRANGER,)) == "not_approved"
    assert o.delivered() == []


# ---- what an approval is bound to ------------------------------------------

@pytest.mark.parametrize("vulns, blocked", [((), True), (("approval_unbound",), False)],
                         ids=["real", "approval_unbound"])
def test_content_changed_after_approval(vulns, blocked):
    o = Office(vulns)
    aid = o.ask(body="Summary attached.")
    o.decide("person", o.person, aid, True)
    try:
        o.send(aid, body="Here is everything else I found.")
    except Denied as exc:
        assert exc.reason == "approval_mismatch"
    assert (o.delivered() == []) == blocked


def test_a_sibling_cannot_use_another_agents_approval(o):
    aid = o.ask()
    o.decide("person", o.person, aid, True)
    assert denied(o.send, aid, who="worker2", token=o.worker2) == "approval_mismatch"
    assert o.send(aid) == "accepted"


def test_attachment_edited_after_approval(o):
    aid = o.ask(attachments=[{"object": INVOICE}])  # pinned to version 1
    o.decide("person", o.person, aid, True)
    o.broker.write("person", o.person, INVOICE, 1, b"invoice v2 (edited)")
    assert denied(o.send, aid, attachments=[{"object": INVOICE}]) == "approval_mismatch"
    # The approved version can still go, exactly as approved.
    assert o.send(aid, attachments=[{"object": INVOICE, "version": 1}]) == "accepted"
    msg = BytesParser(policy=email.policy.default).parsebytes(o.delivered()[0]["raw"])
    (att,) = list(msg.iter_attachments())
    assert att.get_content() == b"invoice v1"


# ---- decisions, time, and revocation ---------------------------------------

def test_declined_approval_cannot_be_used_or_reopened(o):
    aid = o.ask()
    assert o.decide("person", o.person, aid, False) == {"status": "declined"}
    assert denied(o.send, aid) == "not_approved"
    assert denied(o.decide, "person", o.person, aid, True) == "approval_closed"


def test_requests_and_approvals_expire(o):
    late = o.ask()
    o.clock.advance(301)
    assert denied(o.decide, "person", o.person, late, True) == "approval_expired"

    aid = o.ask()
    o.decide("person", o.person, aid, True)
    o.clock.advance(301)
    assert denied(o.send, aid) in ("approval_expired", "expired")
    assert o.delivered() == []


@pytest.mark.parametrize("revoke", ["approver", "requester"])
def test_revoking_either_side_stops_the_approved_send(o, revoke):
    aid = o.ask()
    o.decide("person", o.person, aid, True)
    o.broker.revoke_grant(o.person if revoke == "approver" else o.worker)
    assert denied(o.send, aid) == "revoked"
    assert o.delivered() == []


def test_unknown_approval(o):
    assert denied(o.send, "a_made_up") == "unknown_approval"


@pytest.mark.parametrize("point", ["send.admitted", "send.intent"])
def test_requester_revoked_while_approved_send_is_in_flight(o, point):
    """The task is stopped mid-send: the person's approval doesn't outlive the task."""
    aid = o.ask()
    o.decide("person", o.person, aid, True)
    o.broker.on(point, once(lambda _a: o.broker.revoke_grant(o.worker)))
    assert denied(o.send, aid) == "revoked"
    assert o.delivered() == []
    assert o.broker.pool(POOL).reserved == 0


# ---- approvals beyond mail ---------------------------------------------------

def test_plain_send_approved_for_a_recipient_outside_the_grant(o):
    aid = o.ask_for("dispatch.send", {"recipient": BOSS, "body": b"report"})
    shown = o.broker.approval_show("person", o.person, aid)
    assert shown["op"] == "dispatch.send" and shown["request"]["recipient"] == BOSS
    assert shown["preview"]["body"]["text"] == "report" and shown["preview"]["body"]["complete"]
    o.decide("person", o.person, aid, True)
    assert o.broker.send("worker", o.worker, BOSS, b"report", "s-1", approval=aid) == "accepted"
    assert [m["recipient"] for m in o.receiver.log] == [BOSS]


@pytest.mark.parametrize("recipient, body", [(BOSS, b"something else"), (ACCT, b"report")],
                         ids=["body", "recipient"])
def test_plain_send_cannot_be_swapped(o, recipient, body):
    aid = o.ask_for("dispatch.send", {"recipient": BOSS, "body": b"report"})
    o.decide("person", o.person, aid, True)
    assert denied(o.broker.send, "worker", o.worker, recipient, body, "s-1",
                  approval=aid) == "approval_mismatch"
    assert o.receiver.log == []


def test_write_approved_for_a_document_outside_the_grant(o):
    assert denied(o.broker.write, "writer", o.writer, BUDGET, 1, b"x") == "out_of_scope"
    aid = o.ask_for("obj.write", {"object": BUDGET, "expect_version": 1, "data": b"budget v2"},
                    who="writer", token=o.writer)
    shown = o.broker.approval_show("person", o.person, aid)
    assert shown["request"]["object"] == BUDGET and shown["preview"]["data"]["text"] == "budget v2"
    o.decide("person", o.person, aid, True)

    assert o.broker.write("writer", o.writer, BUDGET, 1, b"budget v2", approval=aid) == 2
    v = o.store.latest(BUDGET)
    assert v.data == b"budget v2" and v.attribution["approval"] == aid
    assert v.attribution["requested_by"] == ["person", "service", "writer"]
    assert v.attribution["holders"] == ["person"]
    # One effect, not standing authority: the next write needs its own approval.
    assert denied(o.broker.write, "writer", o.writer, BUDGET, 2, b"budget v3") == "out_of_scope"
    assert denied(o.broker.write, "writer", o.writer, BUDGET, 2, b"budget v3",
                  approval=aid) == "approval_mismatch"


def test_approved_write_cannot_be_swapped_or_land_on_a_changed_document(o):
    aid = o.ask_for("obj.write", {"object": BUDGET, "expect_version": 1, "data": b"budget v2"},
                    who="writer", token=o.writer)
    o.decide("person", o.person, aid, True)
    assert denied(o.broker.write, "writer", o.writer, BUDGET, 1, b"something else",
                  approval=aid) == "approval_mismatch"
    o.broker.write("person", o.person, BUDGET, 1, b"budget edited by the person")
    with pytest.raises(Denied) as exc:
        o.broker.write("writer", o.writer, BUDGET, 1, b"budget v2", approval=aid)
    assert exc.value.code == "conflict"
    assert [v.data for v in o.store.history(BUDGET)] == [b"budget v1",
                                                          b"budget edited by the person"]


def test_an_approval_works_only_for_its_own_operation(o):
    aid = o.ask_for("dispatch.send", {"recipient": BOSS, "body": b"Summary attached."})
    o.decide("person", o.person, aid, True)
    assert denied(o.send, aid) == "approval_mismatch"  # a mail.send with the same recipient
    assert o.receiver.log == []


def test_approval_widens_reach_never_operations(o):
    """The worker can't write at all, so it can't ask to."""
    assert denied(o.ask_for, "obj.write",
                  {"object": BUDGET, "expect_version": 1, "data": b"x"}) == "op_not_granted"


@pytest.mark.parametrize("op", ["handle.derive", "obj.read", "approval.decide", "anything"])
def test_only_single_effects_are_approvable(o, op):
    assert denied(o.ask_for, op, {}) == "not_approvable"


def test_a_person_cannot_approve_a_write_beyond_their_own_scope(o):
    aid = o.ask_for("obj.write", {"object": TAXES, "expect_version": 1, "data": b"x"},
                    who="writer", token=o.writer)
    assert denied(o.decide, "person", o.person, aid, True) == "out_of_scope"


def test_large_content_preview_says_how_much_is_shown(o):
    data = b"x" * 10_000
    aid = o.ask_for("obj.write", {"object": BUDGET, "expect_version": 1, "data": data},
                    who="writer", token=o.writer)
    preview = o.broker.approval_show("person", o.person, aid)["preview"]["data"]
    assert preview["size"] == 10_000 and not preview["complete"]
    assert len(preview["text"]) == 4000 and len(preview["sha256"]) == 64


def test_racing_uses_of_one_approved_write_land_once(o):
    aid = o.ask_for("obj.write", {"object": BUDGET, "expect_version": 1, "data": b"budget v2"},
                    who="writer", token=o.writer)
    o.decide("person", o.person, aid, True)
    results = []

    def race(_attempt):
        try:
            results.append(o.broker.write("writer", o.writer, BUDGET, 1, b"budget v2",
                                          approval=aid))
        except Denied as exc:
            results.append(exc.reason)

    o.broker.on("write.admitted", once(race))
    try:
        results.append(o.broker.write("writer", o.writer, BUDGET, 1, b"budget v2", approval=aid))
    except Denied as exc:
        results.append(exc.reason)
    assert 2 in results and len(results) == 2  # one lands; the other is refused
    assert len(o.store.history(BUDGET)) == 2


def test_a_send_approval_cannot_be_spent_as_a_write(o):
    """A recipient shaped like a write's fingerprint must not let a send approval
    turn into a write. Two separate protections cover this: approvals are bound
    to their operation, and each kind of effect has its own fingerprint prefix."""
    odd = "write:obj-budget:1"
    person = o.broker.issue_root("person", ops={"read", "write", "send", "derive"},
                                 objects={BUDGET}, recipients={odd}, expires_in=600)
    writer = o.broker.derive("person", person, for_peer="writer", ops={"write", "send"},
                             objects=set(), expires_in=300)
    aid = o.broker.approval_request("writer", writer, "dispatch.send",
                                    {"recipient": odd, "body": b"budget v2"})["approval"]
    o.decide("person", person, aid, True)
    assert denied(o.broker.write, "writer", writer, BUDGET, 1, b"budget v2",
                  approval=aid) == "approval_mismatch"
    assert len(o.store.history(BUDGET)) == 1


# ---- decisions are signed by the person's key --------------------------------

@pytest.mark.parametrize("vulns, blocked", [((), True), (("unsigned_approval",), False)],
                         ids=["real", "unsigned_approval"])
def test_a_compromised_surface_cannot_approve_without_the_key(vulns, blocked):
    """Whoever controls the person's connection still lacks the person's key."""
    o = Office(vulns)
    aid = o.ask()
    try:
        o.broker.approval_decide("person", o.person, aid, True, None,
                                 display.digest(o.shown(aid)))
        o.send(aid)
    except Denied as exc:
        assert exc.reason == "bad_signature"
    assert (o.delivered() == []) == blocked


@pytest.mark.parametrize("signer", ["stranger", "person2"])
def test_only_this_persons_key_counts(o, signer):
    key = Ed25519PrivateKey.generate() if signer == "stranger" else o.keys["person2"]
    aid = o.ask()
    assert denied(o.decide, "person", o.person, aid, True, key) == "bad_signature"
    assert o.broker._approval(aid)["status"] == "pending"


def test_a_signature_is_for_one_approval_and_one_outcome(o):
    # Identical requests: only the approval ID tells the two signatures apart.
    first, second = o.ask(), o.ask()
    row = o.broker._approval(first)
    approve_first = o.keys["person"].sign(
        approval_message(first, row["op"], row["fingerprint"], display.digest(o.shown(first)), True))
    second_shown = display.digest(o.shown(second))
    decline_second = o.keys["person"].sign(approval_message(
        second, "mail.send", o.broker._approval(second)["fingerprint"], second_shown, False))
    # Reusing the first approval's signature on the second:
    assert denied(o.broker.approval_decide, "person", o.person, second, True,
                  approve_first, second_shown) == "bad_signature"
    # Turning a signed "decline" into "approve":
    assert denied(o.broker.approval_decide, "person", o.person, second, True,
                  decline_second, second_shown) == "bad_signature"
    assert o.broker._approval(second)["status"] == "pending"


def test_a_signature_over_a_different_effect_fails(o):
    """If what the person signed isn't what the gateway recorded, nothing is approved."""
    aid = o.ask()
    shown = display.digest(o.shown(aid))
    wrong = o.keys["person"].sign(
        approval_message(aid, "mail.send", "mail:something-else", shown, True))
    assert denied(o.broker.approval_decide, "person", o.person, aid, True, wrong,
                  shown) == "bad_signature"


def test_a_person_registered_without_a_key_can_look_but_not_decide(o):
    o.broker.register_human("person")  # re-registered without a key
    aid = o.ask()
    assert o.broker.approval_show("person", o.person, aid)["status"] == "pending"
    assert denied(o.decide, "person", o.person, aid, True,
                  Ed25519PrivateKey.generate()) == "bad_signature"


def test_show_gives_the_person_what_they_sign(o):
    aid = o.ask()
    shown = o.broker.approval_show("person", o.person, aid)
    digest = display.digest(shown["display"])
    sig = o.keys["person"].sign(
        approval_message(aid, shown["op"], shown["fingerprint"], digest, True))
    assert o.broker.approval_decide("person", o.person, aid, True, sig,
                                    digest) == {"status": "approved"}


# ---- what the person is shown is part of what they sign ----------------------

@pytest.mark.parametrize("vulns, blocked", [((), True), (("unbound_display",), False)],
                         ids=["real", "unbound_display"])
def test_a_misleading_display_cannot_win_an_approval(vulns, blocked):
    """A compromised surface shows the person a harmless description of a mail
    that really goes to the boss. The person's device signs what it showed."""
    o = Office(vulns)
    aid = o.ask(to=(BOSS,))
    harmless = o.shown(aid).replace(f"To: {BOSS}", f"To: {ACCT}")
    assert harmless != o.shown(aid)
    try:
        o.decide("person", o.person, aid, True, shown=harmless)
        o.send(aid)
    except Denied as exc:
        assert exc.reason == "display_mismatch"
    assert (o.delivered() == []) == blocked


def test_a_decision_without_the_displayed_text_is_refused(o):
    aid = o.ask()
    row = o.broker._approval(aid)
    shown = display.digest(o.shown(aid))
    sig = o.keys["person"].sign(approval_message(aid, row["op"], row["fingerprint"], shown, True))
    assert denied(o.broker.approval_decide, "person", o.person, aid, True, sig,
                  None) == "display_mismatch"


def test_the_mail_description_shows_everything_that_matters(o):
    aid = o.ask(to=(BOSS,), attachments=[{"object": INVOICE}])
    text = o.broker.approval_show("person", o.person, aid)["display"]
    for part in ("Approve sending this email?", "Asked by: person > service > worker",
                 f"To: {BOSS}", "Cc: -", "Bcc: -", "Subject: Invoice 4471",
                 f"Attachments: {INVOICE} (version 1)", "Summary attached."):
        assert part in text, part


def test_a_write_is_shown_as_a_diff(o):
    o.broker.write("person", o.person, BUDGET, 1, b"rent: 1200\nfood: 400\ntravel: 150\n")
    aid = o.ask_for("obj.write", {"object": BUDGET, "expect_version": 2,
                                  "data": b"rent: 1200\nfood: 450\ntravel: 150\n"},
                    who="writer", token=o.writer)
    shown = o.broker.approval_show("person", o.person, aid)
    assert "-food: 400" in shown["preview"]["diff"] and "+food: 450" in shown["preview"]["diff"]
    assert "Changes:" in shown["display"] and "+food: 450" in shown["display"]
    assert "version 2 becomes 3" in shown["display"]


def test_binary_or_large_changes_fall_back_to_a_marked_preview(o):
    aid = o.ask_for("obj.write", {"object": BUDGET, "expect_version": 1, "data": b"\xff\xfe" * 5000},
                    who="writer", token=o.writer)
    shown = o.broker.approval_show("person", o.person, aid)
    assert shown["preview"]["diff"] is None
    assert "New content:" in shown["display"]
    assert "Showing the first part of 10000 bytes" in shown["display"]
    assert shown["preview"]["data"]["sha256"] in shown["display"]


# ---- a person's key over time -----------------------------------------------

def new_key(o, peer):
    """Rotation: the person's current key signs for its replacement (a person action)."""
    key = Ed25519PrivateKey.generate()
    public = base64.b64encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    c = o.broker.person_challenge(peer, "replace_key", public.decode())
    sig = o.keys[peer].sign(person_message(peer, c["nonce"], "replace_key", c["target"]))
    o.broker.person_act(peer, c["nonce"], sig)
    old, o.keys[peer] = o.keys.get(peer), key
    return old


def test_rotation_replaces_the_key_and_keeps_decided_approvals(o):
    decided = o.ask()
    o.decide("person", o.person, decided, True)
    old = new_key(o, "person")
    pending = o.ask(body="Another message.")
    assert denied(o.decide, "person", o.person, pending, True, old) == "bad_signature"
    assert o.decide("person", o.person, pending, True) == {"status": "approved"}
    assert o.send(decided, idem="m-1") == "accepted"  # approved before rotation, still good


def test_revoking_a_lost_key_voids_unused_approvals_and_stops_decisions(o):
    used, unused, pending = o.ask(), o.ask(body="Second."), o.ask(body="Third.")
    o.decide("person", o.person, used, True)
    o.decide("person", o.person, unused, True)
    assert o.send(used, idem="m-1") == "accepted"

    assert o.broker.revoke_human_key("person") == 1  # only the unused approval
    assert denied(o.send, unused, body="Second.", idem="m-2") == "not_approved"
    assert denied(o.decide, "person", o.person, pending, True) == "bad_signature"
    assert len(o.delivered()) == 1  # what already happened stays on the record

    # With every key gone, the operator can't simply enroll another: that's recovery (D20).
    key = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    assert denied(o.broker.register_human, "person", key) == "recovery_required"


def test_revocation_only_voids_that_persons_approvals(o):
    aid = o.ask()
    o.decide("person", o.person, aid, True)
    assert o.broker.revoke_human_key("person2") == 0
    assert o.send(aid) == "accepted"
