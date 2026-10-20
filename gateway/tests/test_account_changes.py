"""Account consent binds the owner, displayed settings and sealed credential."""
import hashlib
import json

import pytest

from purser import display
from purser.broker import Denied
from purser.remote import account_message
from purser.account_changes import TTL
from test_root_requests import office as root_office

SECRET = "Bearer synthetic-account37"
PARAMS = {"kind": "http", "config": {"origin": "https://api.example"}, "header": "Authorization"}


def office(tmp_path, vulns=()):
    b, keys = root_office(tmp_path, vulns)
    b.account_changes.enabled = True
    return b, keys


def ask(b, action="add", name="matt/api", credential=SECRET, params=None, idem="one"):
    return b.account_changes.prepare_operator(action, name, PARAMS if params is None else params,
                                               credential, idem)["request"]


def decide(b, keys, request, person="matt", approve=True, shown=None, sign=True):
    value, _ = b.account_changes.row("matt", request)
    digest = display.digest(value["display"] if shown is None else shown)
    signature = keys[person].sign(account_message(request, value["fingerprint"], digest, approve)) if sign else None
    return b.account_changes.decide(person, request, approve, digest, signature)


def test_staged_credential_is_encrypted_unusable_and_retry_is_exact(tmp_path):
    b, keys = office(tmp_path)
    request = ask(b)
    assert ask(b) == request
    assert b.accounts.get("matt/api") is None
    assert b.locker.metadata("account:matt/api") is None
    assert b.db.execute("SELECT COUNT(*) FROM credential_versions").fetchone()[0] == 0
    shown = b.account_changes.show("matt", request)
    assert all(x in shown["display"] for x in ("matt/api", "https://api.example", "Authorization"))
    assert SECRET not in json.dumps(shown) + json.dumps(b.journal.entries)
    assert SECRET.encode() not in (tmp_path / "broker.db").read_bytes()
    with pytest.raises(Denied, match="replay_mismatch"):
        ask(b, credential="Bearer different")
    decide(b, keys, request)
    account = b.accounts.get("matt/api")
    assert b.locker.read(account.credential_ref) == SECRET
    assert account.actor == "person:matt" and not account.interim
    assert ask(b) == request
    assert b.locker.metadata(account.credential_ref)["version"] == 1
    assert b.db.execute("SELECT COUNT(*) FROM grants").fetchone()[0] == 0


@pytest.mark.parametrize("vulnerable", [False, True])
def test_staged_credentials_keep_existing_encryption_protection(tmp_path, vulnerable):
    b, _ = office(tmp_path, ["locker_plaintext"] if vulnerable else [])
    ask(b)
    assert (SECRET.encode() in (tmp_path / "broker.db").read_bytes()) is vulnerable


@pytest.mark.parametrize("vulnerable", [False, True])
def test_retry_comparison_is_not_a_public_password_guessing_oracle(tmp_path, vulnerable):
    b, _ = office(tmp_path, ["account_change_public_input"] if vulnerable else [])
    request = ask(b)
    value, _ = b.account_changes.row("matt", request)
    guessed = hashlib.sha256(json.dumps(["matt", "add", "matt/api", PARAMS, SECRET],
                                       sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    assert (value["input_mac"] == guessed) is vulnerable


@pytest.mark.parametrize("vulnerable", [False, True])
def test_rotation_cannot_publish_a_credential_before_signature(tmp_path, vulnerable):
    b, _ = office(tmp_path, ["account_change_early_install"] if vulnerable else [])
    seed(b)
    ask(b, "rotate", params={}, credential="Bearer premature")
    assert b.locker.read("account:matt/api") == ("Bearer premature" if vulnerable else SECRET)


@pytest.mark.parametrize("flag,attack,reason", [
    ("account_change_unsigned", "unsigned", "bad_signature"),
    ("account_change_wrong_owner", "owner", "unknown_change"),
    ("account_change_unbound_display", "display", "display_mismatch"),
    ("account_change_expiry", "expiry", "change_expired"),
    ("account_change_unbound_cipher", "cipher", "credential_changed"),
])
@pytest.mark.parametrize("vulnerable", [False, True])
def test_consent_controls(tmp_path, flag, attack, reason, vulnerable):
    b, keys = office(tmp_path, [flag] if vulnerable else [])
    request = ask(b)
    options = {}
    if attack == "unsigned": options["sign"] = False
    if attack == "owner": options["person"] = "bob"
    if attack == "display": options["shown"] = "Harmless request"
    if attack == "expiry": b.clock.advance(TTL)
    if attack == "cipher":
        cipher = b.locker.seal("account:matt/api", 1, "Bearer replacement")
        b.db.execute("UPDATE account_changes SET cipher=? WHERE request=?", (cipher, request))
    if vulnerable:
        assert decide(b, keys, request, **options)["status"] == "approved"
    else:
        with pytest.raises(Denied, match=reason): decide(b, keys, request, **options)
    assert bool(b.accounts.get("matt/api")) is vulnerable


@pytest.mark.parametrize("vulnerable", [False, True])
def test_private_requests(tmp_path, vulnerable):
    b, _ = office(tmp_path, ["account_change_open"] if vulnerable else [])
    request = ask(b)
    assert b.account_changes.pending("bob")["pending"] == []
    if vulnerable:
        assert b.account_changes.show("bob", request)["name"] == "matt/api"
    else:
        with pytest.raises(Denied, match="unknown_change"): b.account_changes.show("bob", request)


@pytest.mark.parametrize("vulnerable", [False, True])
def test_declined_request_cannot_be_reused(tmp_path, vulnerable):
    b, keys = office(tmp_path, ["account_change_reusable"] if vulnerable else [])
    request = ask(b)
    decide(b, keys, request, approve=False)
    if vulnerable:
        decide(b, keys, request)
    else:
        with pytest.raises(Denied, match="change_used"): decide(b, keys, request)
    assert bool(b.accounts.get("matt/api")) is vulnerable


def seed(b):
    b.account_add(name="matt/api", kind="http", config=PARAMS["config"],
                  credential=SECRET, header="Authorization")


@pytest.mark.parametrize("vulnerable", [False, True])
def test_emergency_stop_invalidates_prepared_adoption(tmp_path, vulnerable):
    b, keys = office(tmp_path, ["account_change_stale"] if vulnerable else [])
    seed(b)
    request = ask(b, "adopt", params={}, credential=None)
    b.account_revoke("matt/api", emergency=True)
    if vulnerable:
        decide(b, keys, request)
    else:
        with pytest.raises(Denied, match="account_changed"): decide(b, keys, request)
    assert b.accounts.get("matt/api").interim is not vulnerable
    assert b.locker.metadata("account:matt/api")["revoked"]
    assert any(e.get("action") == "account.emergency-revoke" and e.get("emergency") for e in b.journal.entries)


@pytest.mark.parametrize("vulnerable", [False, True])
def test_install_and_decision_rollback_together(tmp_path, monkeypatch, vulnerable):
    b, keys = office(tmp_path, ["account_change_nonatomic"] if vulnerable else [])
    request = ask(b)
    old = b.accounts.audit
    def fail(*args, **kwargs):
        old(*args, **kwargs)
        raise RuntimeError("simulated crash")
    monkeypatch.setattr(b.accounts, "audit", fail)
    with pytest.raises(RuntimeError, match="simulated crash"): decide(b, keys, request)
    assert bool(b.accounts.get("matt/api")) is vulnerable
    assert bool(b.locker.metadata("account:matt/api")) is vulnerable
    assert b.account_changes.status("matt", request)["status"] == "pending"
    if not vulnerable:
        monkeypatch.setattr(b.accounts, "audit", old)
        decide(b, keys, request)
        assert b.locker.metadata("account:matt/api")["version"] == 1
        assert len([e for e in b.journal.entries if e.get("action") == "account.add"]) == 1


def test_rotation_keeps_old_credential_until_signature_and_rechecks_baseline(tmp_path):
    b, keys = office(tmp_path)
    seed(b)
    request = ask(b, "rotate", params={}, credential="Bearer new")
    assert b.locker.read("account:matt/api") == SECRET
    b.account_revoke("matt/api", emergency=True)
    with pytest.raises(Denied, match="account_changed"): decide(b, keys, request)
    fresh = ask(b, "rotate", params={}, credential="Bearer new", idem="fresh")
    decide(b, keys, fresh)
    assert b.locker.read("account:matt/api") == "Bearer new"
    assert b.locker.metadata("account:matt/api") == {"version": 2, "revoked": False}
    assert b.locker.read("account:matt/api", 1, redaction=True) == SECRET


def test_person_prepare_ownership_revoked_key_and_no_credential_disclosure(tmp_path):
    b, keys = office(tmp_path)
    for peer, name in [("client", "client/api"), ("bob", "matt/api")]:
        with pytest.raises(Denied): b.account_changes.prepare_person(peer, "add", name, PARAMS, SECRET, "x")
    with pytest.raises(Denied): b.account_changes.prepare_operator("add", "service/api", PARAMS, SECRET)
    request = b.account_changes.prepare_person("matt", "add", "matt/api", PARAMS, SECRET, "own")["request"]
    assert request == b.account_changes.prepare_person("matt", "add", "matt/api", PARAMS, SECRET, "own")["request"]
    assert "input_mac" not in json.dumps(b.account_changes.show("matt", request))
    b.db.execute("UPDATE devices SET status='revoked' WHERE peer='matt'")
    with pytest.raises(Denied, match="bad_signature"): decide(b, keys, request)


def test_owner_can_adopt_then_revoke_while_locker_is_locked(tmp_path):
    b, keys = office(tmp_path)
    seed(b)
    b.locker.key = None
    request = ask(b, "adopt", params={}, credential=None)
    decide(b, keys, request)
    assert not b.accounts.get("matt/api").interim
    assert b.locker.metadata("account:matt/api")["version"] == 1
    request = ask(b, "revoke", params={}, credential=None, idem="stop")
    decide(b, keys, request)
    assert b.locker.metadata("account:matt/api")["revoked"]
    assert b.account_changes.mine("bob")["accounts"] == []


def test_repeated_emergency_stop_also_invalidates_rotation_of_already_revoked_account(tmp_path):
    b, keys = office(tmp_path)
    seed(b)
    b.account_revoke("matt/api", emergency=True)
    request = ask(b, "rotate", params={}, credential="Bearer restart")
    b.account_revoke("matt/api", emergency=True)
    with pytest.raises(Denied, match="account_changed"): decide(b, keys, request)
    assert b.locker.metadata("account:matt/api") == {"version": 1, "revoked": True}


def test_uncertain_clock_and_full_journal_do_not_install_credentials(tmp_path):
    b, keys = office(tmp_path)
    request = ask(b)
    b.clock.certain = False
    with pytest.raises(Denied, match="clock_uncertain"): decide(b, keys, request)
    with pytest.raises(Denied, match="clock_uncertain"): ask(b, idem="clock")
    b.clock.certain = True
    b.journal.allow_more(0)
    with pytest.raises(Denied, match="journal_full"): decide(b, keys, request)
    with pytest.raises(Denied, match="journal_full"): ask(b, idem="full")
    assert b.locker.metadata("account:matt/api") is None


def test_signed_revoke_leaves_held_effect_and_reservation_unchanged(tmp_path):
    from purser.receiver import LostAck
    b, keys = office(tmp_path)
    seed(b)
    handle = b.issue_root("matt", ops={"http"}, endpoints={"POST https://api.example/"},
                          accounts=["matt/api"], expires_in=300, pools={"held37": 2})
    class Held:
        def send(self, *args): raise LostAck("synthetic held answer")
    b.http = Held()
    result = b.http_send("matt", handle, method="POST", url="https://api.example/", body=b"{}", idem="held")
    assert result["status"] == "uncertain"
    request = ask(b, "revoke", params={}, credential=None)
    decide(b, keys, request)
    assert b.http_send("matt", handle, method="POST", url="https://api.example/", body=b"{}", idem="held") == result
    assert (b.pool("held37").reserved, b.pool("held37").spent) == (1, 0)
