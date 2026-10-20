"""Accounts through the CLI, pinned SDK, MCP stdio and read-only pane.

Observe effects at independent HTTP/SMTP providers and accounting in SQLite.
All keys, identities and configuration files are synthetic and disposable.
"""
import json
import http.client
import sqlite3
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from harness.lab import make_certificate
from harness.smtp_service import SmtpService
from harness.imap_service import ImapService
from test_service import Running, GATEWAY, WebService, Client, Denied, enroll
from test_mcp import McpClient
from test_operator_pane import Pane

SECRET = "Bearer synthetic-person-account-35"
OWNER, TO = "owner@example.test", "friend@example.test"


def admin(service, *args):
    return subprocess.run([sys.executable, "-m", "purser.admin", "--state", str(service.state), *args],
                          cwd=GATEWAY, capture_output=True, text=True, timeout=20)


def agent(service, holder, name, *, accounts=(), ops=("http",), endpoints=(), recipients=()):
    root = service.ok("root.issue", holder=holder, ops=[*ops, "derive"], accounts=list(accounts),
                      endpoints=list(endpoints), recipients=list(recipients), expires_in=3600,
                      pools={"root:" + name: 10})["grant"]
    invitation = service.ok("root.invite", grant=root, name=name, ops=list(ops),
                            endpoints=list(endpoints), recipients=list(recipients), expires_in=1800)
    return enroll(service.gateway, code=invitation["code"], fingerprint=invitation["certificate_sha256"])


def mcp(identity, path):
    identity.save(path)
    client = McpClient(path, task="accounts35")
    assert "result" in client.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                  "clientInfo": {"name": "account-test", "version": "1"}})
    client.rpc("notifications/initialized", notify=True)
    return client


def test_http_account_sdk_mcp_cli_and_pane(tmp_path, monkeypatch, capsys):
    api = WebService()
    s = Running(tmp_path / "service", args=["--health-seconds", "1"]).start()
    mc, pane = None, None
    try:
        from purser import admin as cli
        monkeypatch.setattr(cli.getpass, "getpass", lambda _: SECRET)
        for owner in ("matt", "bob"):
            assert cli.main(["--state", str(s.state), "account", "add", owner + "/api", "--origin", api.origin]) == 0
        assert SECRET not in capsys.readouterr().out
        identity = agent(s, "matt", "agent35", ops=["http", "derive"], accounts=["matt/api"], endpoints=[f"POST {api.origin}/"])
        with Client.remote(identity) as client:
            assert client.describe()["accounts"] == ["matt/api"]
            narrow = client.derive(for_peer=client.peer, ops=["http"], expires_in=600,
                                    endpoints=[f"POST {api.origin}/"], accounts=[], idem="narrow")
            assert client.describe(narrow)["accounts"] == []
            with pytest.raises(Denied, match="out_of_scope"):
                client.http("POST", api.origin + "/echo-auth", idem="narrowed", account="matt/api", handle=narrow)
            with pytest.raises(Denied, match="out_of_scope"):
                client.call("agent.invite", client.handle, name="wider35", ops=["http"], expires_in=600,
                            endpoints=[f"POST {api.origin}/"], accounts=["bob/api"])
            assert client.http("POST", api.origin + "/echo-auth", idem="implicit").succeeded
            assert client.http("POST", api.origin + "/echo-auth", idem="explicit", account="matt/api").succeeded
            reasons = []
            for name in ("bob/api", "bob/unknown"):
                with pytest.raises(Denied) as exc:
                    client.http("POST", api.origin + "/echo-auth", idem="refused", account=name)
                reasons.append((exc.value.code, exc.value.reason))
            assert reasons[0] == reasons[1] == ("denied", "out_of_scope")
        mc = mcp(identity, tmp_path / "identity.json")
        shown, failed = mc.tool("purser_authority")
        assert not failed and shown["accounts"] == ["matt/api"]
        for fields in ({"account": "matt/api"}, {}):
            first, failed = mc.tool("http_request", method="POST", url=api.origin + "/echo-auth", **fields)
            again, _ = mc.tool("http_request", method="POST", url=api.origin + "/echo-auth", **fields)
            assert not failed and first == again and first["status"] == "accepted"
        assert len(api.effects()) == 4
        assert all(r["headers"]["authorization"] == SECRET for r in api.log)
        assert SECRET not in json.dumps(mc.seen)
        until = time.monotonic() + 15
        while time.monotonic() < until:
            health = s.ok("status")["health"]["tools"]
            if set(health) == {"matt/api", "bob/api"}:
                break
            time.sleep(.05)
        assert set(health) == {"matt/api", "bob/api"} and all(h["ok"] for h in health.values())
        pane = Pane(s.state)
        pane.login()
        status, _, raw = pane.get("/api/accounts")
        assert status == 200 and SECRET.encode() not in raw
        assert {a["name"] for a in json.loads(raw)["accounts"]} == {"matt/api", "bob/api"}
        assert pane.get("/api/act/account.policy", method="POST", extra={
            "Origin": f"http://localhost:{pane.port}", "X-Purser-Pane": "act"})[0] == 405
        assert {e["account"] for e in s.ok("view.effects")["effects"]} == {"matt/api"}
        assert SECRET not in admin(s, "account", "list").stdout
        # Exercise the real CLI parser and operator socket, with synthetic getpass input.
        rotated = "Bearer synthetic-rotated-person-account-35"
        monkeypatch.setattr(cli.getpass, "getpass", lambda _: rotated)
        assert cli.main(["--state", str(s.state), "account", "rotate", "matt/api"]) == 0
        assert rotated not in capsys.readouterr().out
        with Client.remote(identity) as client:
            assert client.http("POST", api.origin + "/echo-auth", idem="rotated", account="matt/api").succeeded
        assert api.log[-1]["headers"]["authorization"] == rotated
        assert admin(s, "account", "revoke", "matt/api").returncode == 0
        with Client.remote(identity) as client:
            with pytest.raises(Denied, match="credential_revoked"):
                client.http("POST", api.origin + "/echo-auth", idem="revoked", account="matt/api")
        with sqlite3.connect(s.state / "broker.db") as db:
            assert db.execute("SELECT reserved,spent FROM pools WHERE pid='root:agent35'").fetchone() == (0, 5)
        assert SECRET.encode() not in (s.state / "broker.db").read_bytes()
    finally:
        if pane: pane.close()
        if mc: mc.close()
        s.stop()
        api.close()


@pytest.fixture
def mailbox(tmp_path):
    cert, key = make_certificate(tmp_path, "account-mail")
    smtp = SmtpService(str(cert), str(key))
    imap = ImapService(smtp, str(cert), str(key), owner=OWNER)
    cfg = {"host": "127.0.0.1", "port": smtp.port, "username": smtp.username, "password": smtp.password,
           "from": OWNER, "ca_file": str(cert), "imap_host": "127.0.0.1", "imap_port": imap.port}
    source = tmp_path / "synthetic-mail.json"
    source.write_text(json.dumps(cfg))
    source.chmod(0o600)
    yield SimpleNamespace(smtp=smtp, imap=imap, source=source, cfg=cfg)
    imap.close()
    smtp.close()


def test_import_mail_survives_source_deletion_and_legacy_is_retired(tmp_path, mailbox, monkeypatch, capsys):
    s = Running(tmp_path / "service", args=["--smtp-config", str(mailbox.source)]).start()
    mc = None
    try:
        legacy = agent(s, "matt", "legacy35", ops=["send"], recipients=[TO])
        with Client.remote(legacy) as client:
            assert client.mail(to=[TO], subject="Legacy", body="Hello", idem="legacy").succeeded
        imported = admin(s, "account", "import-mail", "--owner", "matt", "--from", str(mailbox.source))
        assert imported.returncode == 0, imported.stderr
        assert json.loads(imported.stdout)["account"] == "matt/icloud-mail"
        assert mailbox.source.exists() and mailbox.cfg["password"] not in imported.stdout + imported.stderr
        with Client.remote(legacy) as client:
            with pytest.raises(Denied, match="out_of_scope"):
                client.mail(to=[TO], subject="After import", body="Hello", idem="retired")
        identity = agent(s, "matt", "mail35", ops=["send"], recipients=[TO], accounts=["matt/icloud-mail"])
        mailbox.source.unlink()  # Only this test-created synthetic file.
        s.stop()
        s = Running(s.state, args=["--smtp-config", str(mailbox.source), "--health-seconds", "1"]).start()
        identity.address = s.gateway
        with Client.remote(identity) as client:
            for name, options in (("implicit", {}), ("explicit", {"account": "matt/icloud-mail"})):
                assert client.mail(to=[TO], subject=name, body="Hello", idem=name, **options).succeeded
        mc = mcp(identity, tmp_path / "mail-identity.json")
        for fields in ({"account": "matt/icloud-mail"}, {}):
            out, failed = mc.tool("send_mail", to=[TO], subject="MCP", body="Hello", **fields)
            again, _ = mc.tool("send_mail", to=[TO], subject="MCP", body="Hello", **fields)
            assert not failed and out["status"] == "accepted" and again == out
        assert len(mailbox.smtp.messages) == 5
        from purser import admin as cli
        rotated = "synthetic-rotated-mail-account-35"
        answers = iter((mailbox.cfg["username"], rotated))
        monkeypatch.setattr(cli.getpass, "getpass", lambda _: next(answers))
        assert cli.main(["--state", str(s.state), "account", "rotate", "matt/icloud-mail"]) == 0
        assert rotated not in capsys.readouterr().out
        mailbox.smtp.password = rotated
        with Client.remote(identity) as client:
            assert client.mail(to=[TO], subject="Rotated", body="Hello", idem="rotated", account="matt/icloud-mail").succeeded
        assert len(mailbox.smtp.messages) == 6
        assert all(m["from"] == OWNER and sorted(m["to"]) == sorted([OWNER, TO]) for m in mailbox.smtp.messages)
        until = time.monotonic() + 15
        while time.monotonic() < until:
            accounts = {a["name"]: a for a in s.ok("view.accounts")["accounts"]}
            if (accounts["matt/icloud-mail"]["health"] or {}).get("ok"):
                break
            time.sleep(.05)
        assert accounts["matt/icloud-mail"]["health"]["ok"]
        assert accounts["service/legacy-mail"]["status"] == "revoked"
        assert all(e["account"] == "matt/icloud-mail" for e in s.ok("view.effects")["effects"][1:])
        shown = json.dumps(accounts) + imported.stdout + json.dumps(s.journal())
        for secret in (mailbox.cfg["username"], mailbox.cfg["password"], rotated):
            assert secret not in shown and secret.encode() not in (s.state / "broker.db").read_bytes()
    finally:
        if mc: mc.close()
        s.stop()


def test_service_pool_holds_across_people_processes_and_restart(tmp_path):
    api = WebService()
    s = Running(tmp_path / "service").start()
    try:
        name = "service/shared"
        s.ok("account.add", name=name, kind="http", config={"origin": api.origin}, header="Authorization",
             credential=SECRET, policy={"people": ["matt", "bob"], "ops": ["http"],
                                       "endpoints": [f"POST {api.origin}/"]}, budget=2)
        policy = tmp_path / "policy.json"
        policy.write_text(json.dumps({"people": ["matt", "bob"], "ops": ["http"], "endpoints": [f"POST {api.origin}/"]}))
        assert admin(s, "account", "policy", name, "--policy", str(policy), "--budget", "1").returncode == 0
        matt, bob = [agent(s, p, p + "35", endpoints=[f"POST {api.origin}/"]) for p in ("matt", "bob")]
        with Client.remote(matt) as client:
            assert client.http("POST", api.origin + "/echo-auth", idem="matt", account=name).succeeded
        s.stop()
        s = Running(s.state).start()
        bob.address = s.gateway
        with Client.remote(bob) as client:
            with pytest.raises(Denied, match="budget_exhausted"):
                client.http("POST", api.origin + "/echo-auth", idem="bob", account=name)
        assert len(api.effects()) == 1
        with sqlite3.connect(s.state / "broker.db") as db:
            assert db.execute("SELECT lim,reserved,spent FROM pools WHERE pid=?", ("account:" + name,)).fetchone() == (1, 0, 1)
    finally:
        s.stop()
        api.close()


@pytest.mark.parametrize("vulnerable", [False, True])
def test_accounts_are_read_only_in_the_pane(tmp_path, vulnerable):
    api = WebService()
    s = Running(tmp_path / "service").start()
    pane = None
    try:
        name = "service/pane"
        s.ok("account.add", name=name, kind="http", config={"origin": api.origin}, header="Authorization",
             credential=SECRET, policy={"people": "everyone", "ops": ["http"], "endpoints": [f"POST {api.origin}/"]}, budget=1)
        pane = Pane(s.state, ["pane_account_mutation"] if vulnerable else [])
        conn = http.client.HTTPConnection("127.0.0.1", pane.port, timeout=10)
        conn.request("POST", "/api/act/revoke_account", body=json.dumps({"account": name, "confirm": name}),
                     headers={"Host": f"localhost:{pane.port}", "Origin": f"http://localhost:{pane.port}",
                              "X-Purser-Pane": "act", "Authorization": "Bearer " + pane.token})
        response = conn.getresponse()
        assert response.status == (200 if vulnerable else 405)
        response.read()
        conn.close()
        [account] = s.ok("view.accounts")["accounts"]
        assert account["status"] == ("revoked" if vulnerable else "available")
        assert api.log == []
    finally:
        if pane: pane.close()
        s.stop()
        api.close()
