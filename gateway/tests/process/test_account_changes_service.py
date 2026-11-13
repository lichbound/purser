"""Owner account consent through real services, passkeys, CLI and provider logs."""
import json
import sqlite3
from types import SimpleNamespace

import pytest

from test_service import Running, Client, Denied, WebService, enroll
from test_root_requests_service import configured, pair, ok
from test_pairing import decide_on_device, purser_person
from test_accounts_service import mailbox, TO, OWNER

SECRET = "Bearer synthetic-owner37"


def add(s, origin, **extra):
    return s.ok("account.add", name="matt/api", kind="http", config={"origin": origin},
                header="Authorization", credential=SECRET, **extra)


def client_identity(s, device, passkey, origin):
    scope = {"ops": ["http", "derive"], "endpoints": [f"POST {origin}/"],
             "accounts": ["matt/api"], "budget": 5, "expires_in": 300}
    request = ok(device.gateway.call("root.request", person="matt", scope=scope, idem="root"))["request"]
    assert decide_on_device(device, passkey, request)["ok"]
    device.get("/grants", {})
    invite = ok(device.gateway.call("agent.invite", device.gateway.handle, name="client37",
                ops=["http"], accounts=["matt/api"], endpoints=scope["endpoints"], expires_in=200))
    return enroll(s.gateway, code=invite["code"], fingerprint=s.ok("status")["certificate_sha256"])


def test_cli_stages_device_signs_provider_uses_new_key_only_after_consent(tmp_path, monkeypatch, capsys):
    from purser import admin
    state = tmp_path / "service"
    api = WebService()
    configured(state, origins=[api.origin])
    s = Running(state).start()
    try:
        device, passkey = pair(s)
        monkeypatch.setattr(admin.getpass, "getpass", lambda _: SECRET)
        command = ["--state", str(state), "account", "add", "matt/api", "--origin", api.origin, "--idem", "add37"]
        assert admin.main(command) == 0
        staged = json.loads(capsys.readouterr().out)
        assert staged["status"] == "pending" and s.ok("account.list")["accounts"] == []
        assert s.ok("status")["approvals_pending"] == 1
        assert device.get("/pending", {})[1]["pending"][0]["approval"] == staged["request"]
        views = json.dumps(s.ok("view.approvals"))
        assert SECRET not in views and "input_mac" not in views and "cipher" not in views
        assert decide_on_device(device, passkey, staged["request"])["ok"]
        identity = client_identity(s, device, passkey, api.origin)
        with Client.remote(identity) as client:
            with pytest.raises(Denied, match="not_a_person"):
                client.call("account.prepare", action="revoke", name="matt/api", idem="agent")
            assert client.http("POST", api.origin + "/echo-auth", idem="old").succeeded
            assert SECRET not in json.dumps(client.describe())
        assert api.log[-1]["headers"]["authorization"] == SECRET
        new_secret = "Bearer synthetic-owner37-rotated"
        monkeypatch.setattr(admin.getpass, "getpass", lambda _: new_secret)
        assert admin.main(["--state", str(state), "account", "rotate", "matt/api", "--idem", "rotate37"]) == 0
        rotated = json.loads(capsys.readouterr().out)
        assert s.ok("account.list")["accounts"][0]["credential_version"] == 1
        with Client.remote(identity) as client:
            assert client.http("POST", api.origin + "/echo-auth", idem="waiting").succeeded
        assert api.log[-1]["headers"]["authorization"] == SECRET
        # Prepared ciphertext and consumed decisions survive service restart.
        s.stop()
        s = Running(state).start()
        identity.address = s.gateway
        device.state["gateway"] = s.gateway
        device.gateway = purser_person.Gateway(device.state)
        assert decide_on_device(device, passkey, rotated["request"])["ok"]
        assert not decide_on_device(device, passkey, rotated["request"])["ok"]
        with Client.remote(identity) as client:
            assert client.http("POST", api.origin + "/echo-auth", idem="new").succeeded
        assert api.log[-1]["headers"]["authorization"] == new_secret
        stale = s.ok("account.rotate", name="matt/api", credential="Bearer later")
        s.ok("account.revoke", name="matt/api")
        assert not decide_on_device(device, passkey, stale["request"])["ok"]
        with Client.remote(identity) as client:
            with pytest.raises(Denied, match="credential_revoked"):
                client.http("POST", api.origin + "/echo-auth", idem="stopped")
        assert len(api.log) == 3
        assert any(e.get("action") == "account.emergency-revoke" and e.get("emergency") for e in s.journal())
        with sqlite3.connect(state / "broker.db") as db:
            assert db.execute("SELECT version,revoked FROM locker_credentials WHERE ref='account:matt/api'").fetchone() == (2, 1)
        for secret in (SECRET, new_secret):
            assert secret.encode() not in (state / "broker.db").read_bytes()
            assert secret not in json.dumps(s.journal()) + json.dumps(s.ok("view.approvals"))
    finally:
        s.stop()
        api.close()


@pytest.mark.parametrize("vulnerable", [False, True])
def test_operator_cannot_add_unsigned_person_accounts_after_cutover(tmp_path, vulnerable):
    state = tmp_path / "service"
    configured(state)
    s = Running(state, ["operator_unsigned_person_accounts"] if vulnerable else []).start()
    try:
        device, passkey = pair(s)
        reply = add(s, "https://api.example")
        accounts = s.ok("account.list")["accounts"]
        assert bool(accounts) is vulnerable
        if not vulnerable:
            assert reply["status"] == "pending"
            assert decide_on_device(device, passkey, reply["request"])["ok"]
            assert s.ok("account.list")["accounts"][0]["actor"] == "person:matt"
    finally:
        s.stop()


def test_existing_account_adoption_and_signed_owner_stop(tmp_path):
    state = tmp_path / "service"
    s = Running(state).start()
    try:
        add(s, "https://api.example")
        s.stop()
        configured(state)
        s = Running(state).start()
        device, passkey = pair(s)
        assert device.get("/accounts", {})[1]["accounts"][0]["interim"]
        staged = device.post("/account-action", {"action": "adopt", "name": "matt/api"})[1]
        assert decide_on_device(device, passkey, staged["request"])["ok"]
        adopted = device.get("/accounts", {})[1]["accounts"][0]
        assert not adopted["interim"] and adopted["credential_version"] == 1
        staged = device.post("/account-action", {"action": "revoke", "name": "matt/api"})[1]
        assert s.ok("account.list")["accounts"][0]["status"] == "available"
        assert decide_on_device(device, passkey, staged["request"])["ok"]
        assert s.ok("account.list")["accounts"][0]["status"] == "revoked"
        # The latch keeps account signatures required even if caps are removed.
        s.stop()
        configured(state, None)
        s = Running(state).start()
        assert s.ok("account.rotate", name="matt/api", credential="Bearer proposed")["status"] == "pending"
    finally:
        s.stop()


def test_owner_terminal_prepares_credential_without_browser_or_stdout_secret(tmp_path, monkeypatch):
    state = tmp_path / "service"
    configured(state)
    s = Running(state).start()
    try:
        device, passkey = pair(s)
        monkeypatch.setattr(purser_person.getpass, "getpass", lambda _: SECRET)
        args = SimpleNamespace(action="add", name="api", idem="terminal", origin="https://api.example",
                               header="Authorization", idempotent=False, window=None)
        result = ok(purser_person.prepare_account(device, args))
        assert result["status"] == "pending" and SECRET not in json.dumps(result)
        assert decide_on_device(device, passkey, result["request"])["ok"]
        args.action, args.idem = "rotate", "terminal-rotate"
        result = ok(purser_person.prepare_account(device, args))
        assert decide_on_device(device, passkey, result["request"])["ok"]
        assert s.ok("account.list")["accounts"][0]["credential_version"] == 2
    finally:
        s.stop()


def test_mail_import_keeps_legacy_live_until_signature_and_source_retained(tmp_path, mailbox):
    state = tmp_path / "service"
    configured(state)
    s = Running(state, args=["--smtp-config", str(mailbox.source)]).start()
    try:
        device, passkey = pair(s)
        before = s.ok("account.list")["accounts"][0]
        staged = s.ok("account.import-mail", owner="matt", label="mail", path=str(mailbox.source), idem="mail")
        assert staged["source_retained"] and mailbox.source.exists()
        assert s.ok("account.list")["accounts"] == [before]
        assert mailbox.cfg["password"] not in device.get("/approval", {"id": staged["request"]})[1]["display"]
        assert decide_on_device(device, passkey, staged["request"])["ok"]
        accounts = {a["name"]: a for a in s.ok("account.list")["accounts"]}
        assert accounts["service/legacy-mail"]["status"] == "revoked"
        assert accounts["service/legacy-mail"]["policy"]["ops"] == []
        assert accounts["matt/mail"]["actor"] == "person:matt"
        assert mailbox.source.exists()
        scope = {"ops": ["send"], "recipients": [TO], "accounts": ["matt/mail"], "budget": 1, "expires_in": 300}
        rid = ok(device.gateway.call("root.request", person="matt", scope=scope, idem="mail-root"))["request"]
        assert decide_on_device(device, passkey, rid)["ok"]
        device.get("/grants", {})
        response = device.gateway.call("mail.send", device.gateway.handle, to=[TO], subject="Signed account", body="Synthetic", idem="mail37")
        assert ok(response)["status"] == "accepted"
        assert len(mailbox.smtp.messages) == 1
        assert mailbox.smtp.messages[0]["to"] == [TO, OWNER]  # Owner evidence copy.
    finally:
        s.stop()
