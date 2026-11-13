"""D28 root issuance: consent creates bounded authority exactly once."""
import copy

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from purser import display
from purser.broker import Broker, Denied
from purser.clock import VirtualClock
from purser.journal import Journal
from purser.receiver import FakeReceiver
from purser.remote import root_message, person_message
from purser.root_requests import limits, MAX_SECONDS, TTL
from purser.store import VersionedStore

CAPS = {"ops": ["read", "write", "send", "http", "derive"], "max_seconds": 3600,
        "budgets": {"send": 3, "http": 5},
        "envelopes": {p: {"recipients": ["recipient@example.test"], "endpoints": ["POST https://api.example/"]}
                      for p in ("matt", "bob")}}
SCOPE = {"ops": ["read", "send", "derive"], "objects": ["obj-notes"],
         "recipients": ["recipient@example.test"], "budget": 2, "expires_in": 300}


def office(tmp_path, vulns=(), keys=None):
    keys = keys or {n: Ed25519PrivateKey.generate() for n in ("matt", "bob")}
    store = VersionedStore()
    store.create("obj-notes", b"notes")
    b = Broker(store, FakeReceiver(), VirtualClock(), Journal(), db_path=tmp_path / "broker.db",
               vulnerabilities=vulns)
    for n, key in keys.items():
        if not b._ever_enrolled(n):
            b.register_human(n, key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    b.register_peer("client")
    b.register_peer("intruder")
    b.assign_owners("matt")  # D31: matt owns the fixture documents
    b.root_requests.caps = copy.deepcopy(CAPS)
    return b, keys


def ask(b, scope=None, requester="client", person="matt", idem="request-1"):
    return b.root_requests.request(requester, person, scope or SCOPE, idem)["request"]


def decide(b, keys, rid, *, person="matt", shown=None, approve=True, sign=True):
    value = b.root_requests.row("matt", rid, person=True)
    digest = display.digest(shown if shown is not None else value["display"])
    signature = keys[person].sign(root_message(rid, value["fingerprint"], digest, approve)) if sign else None
    return b.root_requests.decide(person, rid, approve, digest, signature)


def grants(b):
    return b.db.execute("SELECT gid,holder,parent FROM grants ORDER BY rowid").fetchall()


def test_no_authority_before_consent_and_one_shared_owner_lineage(tmp_path):
    b, keys = office(tmp_path)
    rid = ask(b)
    assert grants(b) == [] and "handle" not in b.root_requests.status("client", rid)
    shown = b.root_requests.show("matt", rid)["display"]
    assert all(name in shown for name in ("client", "matt", "obj-notes", "recipient@example.test", "budget: 2"))
    decide(b, keys, rid)
    result = b.root_requests.status("client", rid)
    child, root = b._grant(result["grant"]), b._grant(result["root"])
    assert child.parent == root.gid and root.holder == "matt" and child.holder == "client"
    assert child.ops == root.ops == frozenset(SCOPE["ops"])
    assert child.pools == root.pools and b.pool(root.pools[0]).limit == 2
    b.send("client", child.token, SCOPE["recipients"][0], b"one", "one")
    b.send("matt", root.token, SCOPE["recipients"][0], b"two", "two")
    with pytest.raises(Denied, match="budget_exhausted"):
        b.send("client", child.token, SCOPE["recipients"][0], b"three", "three")
    assert len(b.receiver.log) == 2


@pytest.mark.parametrize("flag,attack,reason", [
    ("root_unsigned", "unsigned", "bad_signature"),
    ("root_unbound_display", "display", "display_mismatch"),
    ("root_wrong_person", "person", "unknown_request"),
    ("root_ignore_expiry", "expired", "request_expired"),
    ("root_skip_recheck", "recheck", "root_cap_exceeded"),
])
@pytest.mark.parametrize("vulnerable", [False, True])
def test_root_consent_protections(tmp_path, flag, attack, reason, vulnerable):
    b, keys = office(tmp_path, [flag] if vulnerable else [])
    rid = ask(b)
    options = {}
    if attack == "unsigned": options["sign"] = False
    if attack == "display": options["shown"] = "Approve a harmless read?"
    if attack == "person": options["person"] = "bob"
    if attack == "expired": b.clock.advance(TTL)
    if attack == "recheck": b.root_requests.caps["budgets"]["send"] = 1
    if vulnerable:
        assert decide(b, keys, rid, **options)["status"] == "approved"
    else:
        with pytest.raises(Denied, match=reason): decide(b, keys, rid, **options)
    assert bool(grants(b)) is vulnerable


@pytest.mark.parametrize("vulnerable", [False, True])
def test_caps_bound_new_requests(tmp_path, vulnerable):
    b, _ = office(tmp_path, ["root_unchecked_caps"] if vulnerable else [])
    scope = {**SCOPE, "budget": 4}
    if vulnerable:
        ask(b, scope)
    else:
        with pytest.raises(Denied, match="root_cap_exceeded"): ask(b, scope)
    assert bool(b.root_requests.pending("matt")["pending"]) is vulnerable


@pytest.mark.parametrize("vulnerable", [False, True])
def test_status_is_private_and_child_handle_never_goes_to_another_peer(tmp_path, vulnerable):
    b, keys = office(tmp_path, ["root_open_status"] if vulnerable else [])
    rid = ask(b)
    decide(b, keys, rid)
    if vulnerable:
        assert b.root_requests.status("intruder", rid)["status"] == "approved"
    else:
        with pytest.raises(Denied, match="unknown_request"): b.root_requests.status("intruder", rid)
    assert "handle" not in b.root_requests.status("matt", rid)


@pytest.mark.parametrize("vulnerable", [False, True])
def test_owner_view_does_not_disclose_the_clients_handle(tmp_path, vulnerable):
    b, keys = office(tmp_path, ["root_peer_unbound"] if vulnerable else [])
    rid = ask(b)
    decide(b, keys, rid)
    assert ("handle" in b.root_requests.status("matt", rid)) is vulnerable


@pytest.mark.parametrize("vulnerable", [False, True])
def test_decision_replay_never_mints_another_budget(tmp_path, vulnerable):
    b, keys = office(tmp_path, ["root_repeat_issue"] if vulnerable else [])
    rid = ask(b)
    decide(b, keys, rid)
    before = grants(b)
    if vulnerable:
        decide(b, keys, rid)
    else:
        with pytest.raises(Denied, match="request_used"): decide(b, keys, rid)
    assert (len(grants(b)) > len(before)) is vulnerable


def test_request_id_survives_restart_expiry_and_revocation(tmp_path):
    b, keys = office(tmp_path)
    rid = ask(b)
    decide(b, keys, rid)
    old = b.root_requests.status("client", rid)
    b.revoke_grant(b._grant(old["root"]).token)
    b.db.close()
    b, _ = office(tmp_path, keys=keys)
    assert ask(b) == rid
    assert b.root_requests.status("client", rid) == {**old, "grant_status": "revoked"}
    with pytest.raises(Denied, match="replay_mismatch"): ask(b, {**SCOPE, "budget": 1})
    assert len(grants(b)) == 2


@pytest.mark.parametrize("vulnerable", [False, True])
def test_failed_issuance_rolls_back_roots_pools_decision_and_journal(tmp_path, monkeypatch, vulnerable):
    b, keys = office(tmp_path, ["root_nonatomic"] if vulnerable else [])
    rid = ask(b)
    before = list(b.journal.entries)
    real = b.root_requests.issue
    def fail(value):
        real(value)
        raise RuntimeError("synthetic commit failure")
    monkeypatch.setattr(b.root_requests, "issue", fail)
    with pytest.raises(RuntimeError, match="synthetic"): decide(b, keys, rid)
    assert bool(grants(b)) is vulnerable
    assert b.root_requests.status("client", rid)["status"] == "pending"
    assert (b.journal.entries != before) is vulnerable
    assert bool(b.db.execute("SELECT 1 FROM pools").fetchone()) is vulnerable


@pytest.mark.parametrize("vulnerable", [False, True])
def test_root_revocation_needs_owners_fresh_signature(tmp_path, vulnerable):
    b, keys = office(tmp_path, ["root_unsigned_revoke"] if vulnerable else [])
    rid = ask(b)
    decide(b, keys, rid)
    result = b.root_requests.status("client", rid)
    challenge = b.person_challenge("matt", "revoke_root", result["root"])
    if vulnerable:
        b.person_act("matt", challenge["nonce"])
    else:
        with pytest.raises(Denied, match="bad_signature"): b.person_act("matt", challenge["nonce"])
    assert (b.root_requests.status("client", rid)["grant_status"] == "revoked") is vulnerable
    if not vulnerable:
        sig = keys["matt"].sign(person_message("matt", challenge["nonce"], "revoke_root", result["root"]))
        b.person_act("matt", challenge["nonce"], sig)
        with pytest.raises(Denied, match="revoked"):
            b.read("client", result["handle"], "obj-notes")


def test_expired_declined_and_lost_keys_never_create_authority(tmp_path):
    b, keys = office(tmp_path)
    rid = ask(b)
    decide(b, keys, rid, approve=False)
    assert not grants(b)
    with pytest.raises(Denied, match="request_used"): decide(b, keys, rid)
    rid = ask(b, idem="another")
    b.revoke_human_key("matt")
    with pytest.raises(Denied, match="bad_signature"): decide(b, keys, rid)
    assert not grants(b)


@pytest.mark.parametrize("caps", [True, {}, {**CAPS, "max_seconds": MAX_SECONDS + 1},
                                  {**CAPS, "budgets": {"send": True, "http": 5}}])
def test_invalid_caps_never_enable_issuance(caps):
    with pytest.raises(ValueError): limits(caps)


@pytest.mark.parametrize("changed", [
    {"ops": ["read"]}, {"objects": []}, {"recipients": []}, {"budget": 1},
    {"expires_in": 299}, {"max_recipients": 1}, {"writes": []}, {"pins": {"obj-notes": 1}},
    {"endpoints": ["POST https://api.example/"]},
])
def test_replayed_request_binds_every_scope_field(tmp_path, changed):
    b, keys = office(tmp_path)
    rid = ask(b)
    with pytest.raises(Denied, match="replay_mismatch"):
        ask(b, {**SCOPE, **changed})
    assert b.root_requests.status("client", rid)["status"] == "pending" and not grants(b)


def test_named_accounts_and_policy_are_rechecked_on_signature(tmp_path):
    b, keys = office(tmp_path)
    name = "service/api"
    b.account_add(name, "http", {"origin": "https://api.example"}, "synthetic-account36",
                  header="Authorization", policy={"people": ["matt"], "ops": ["http"],
                  "endpoints": ["POST https://api.example/"]}, budget=3)
    scope = {**SCOPE, "accounts": [name], "ops": ["http"], "endpoints": ["POST https://api.example/"]}
    rid = ask(b, scope)
    with pytest.raises(Denied, match="replay_mismatch"):
        ask(b, {**scope, "accounts": []})
    b.account_policy(name, {"people": ["bob"], "ops": ["http"], "endpoints": ["POST https://api.example/"]})
    with pytest.raises(Denied, match="out_of_scope"): decide(b, keys, rid)
    assert not grants(b)


def test_clock_and_audit_room_are_required_for_new_authority(tmp_path):
    b, keys = office(tmp_path)
    rid = ask(b)
    b.clock.certain = False
    with pytest.raises(Denied, match="clock_uncertain"): decide(b, keys, rid)
    with pytest.raises(Denied, match="clock_uncertain"): ask(b, idem="clock")
    b.clock.certain = True
    b.journal.allow_more(0)
    with pytest.raises(Denied, match="journal_full"): decide(b, keys, rid)
    assert not grants(b)


def test_signature_cannot_be_reused_for_another_request_or_effect_approval(tmp_path):
    b, keys = office(tmp_path)
    rid = ask(b)
    first = b.root_requests.show("matt", rid)
    digest = display.digest(first["display"])
    signature = keys["matt"].sign(root_message(rid, first["fingerprint"], digest, True))
    other = ask(b, idem="second")
    second = b.root_requests.show("matt", other)
    with pytest.raises(Denied, match="bad_signature"):
        b.root_requests.decide("matt", other, True, display.digest(second["display"]), signature)
    assert not grants(b)


@pytest.mark.parametrize("field,value", [("budget", True), ("budget", -1), ("expires_in", float("nan")),
                                        ("expires_in", MAX_SECONDS + 1), ("objects", "obj-notes"),
                                        ("pins", {"obj-notes": True})])
def test_malformed_scope_never_creates_a_request(tmp_path, field, value):
    b, _ = office(tmp_path)
    with pytest.raises(Denied, match="schema"): ask(b, {**SCOPE, field: value})
    assert not b.root_requests.pending("matt")["pending"]


@pytest.mark.parametrize("vulnerable", [False, True])
def test_new_session_cannot_collect_a_previous_clients_grant(tmp_path, vulnerable):
    b, keys = office(tmp_path, ["root_rebound_client"] if vulnerable else [])
    b.register_session("client", bytes(range(32)))
    rid = ask(b)
    decide(b, keys, rid)
    b.revoke_session("client")
    b.register_session("client", bytes(reversed(range(32))))
    if vulnerable:
        assert b.root_requests.status("client", rid)["handle"]
    else:
        with pytest.raises(Denied, match="requester_changed"): b.root_requests.status("client", rid)


def test_lost_client_session_is_rechecked_before_signing(tmp_path):
    b, keys = office(tmp_path)
    b.register_session("client", bytes(range(32)))
    rid = ask(b)
    b.revoke_session("client")
    with pytest.raises(Denied, match="requester_changed"): decide(b, keys, rid)
    assert not grants(b)


@pytest.mark.parametrize("vulnerable", [False, True])
def test_display_names_the_documents_the_grant_may_change(tmp_path, vulnerable):
    # An omitted write scope means every listed object except pins; `null` reads as none.
    b, keys = office(tmp_path, ["root_raw_writes"] if vulnerable else [])
    b.create_object("obj-pinned", b"pinned", owner="matt")
    scope = {"ops": ["read", "write"], "objects": ["obj-notes", "obj-pinned"],
             "pins": {"obj-pinned": 1}, "budget": 0, "expires_in": 300}
    rid = ask(b, scope)
    shown = b.root_requests.show("matt", rid)["display"]
    assert ('writes: ["obj-notes"]' in shown) is not vulnerable
    assert ("writes: null" in shown) is vulnerable
    decide(b, keys, rid)
    grant = b._grant(b.root_requests.status("client", rid)["grant"])
    assert sorted(grant.writable) == ["obj-notes"]  # what the display now says
    read_only = b.root_requests.show("matt", ask(b, {**scope, "ops": ["read"]}, idem="request-2"))["display"]
    assert ("writes: []" in read_only) is not vulnerable
