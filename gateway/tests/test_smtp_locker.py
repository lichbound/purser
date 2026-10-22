"""SMTP login versions and secret-bearing provider receipts."""
import json
import pytest
from test_smtp import server, office, send, config
from purser.broker import Broker, Denied
from purser.clock import VirtualClock
from purser.journal import Journal
from purser.smtp import _SMTP, SmtpReceiver
from purser.store import VersionedStore


@pytest.mark.parametrize("vulns", [(), ("leak_credentials",)])
def test_mail_receipt_redacts_the_password_sent(server, tmp_path, monkeypatch, vulns):
    b, task = office(server, tmp_path)
    b.locker.vulns = set(vulns)
    b.receiver.protect(b.locker, "mail:legacy")
    getreply = _SMTP.getreply
    def echo(receiver):
        code, reply = getreply(receiver)
        return code, (b"queued " + server.password.encode() + b" " + server.username.encode() if reply == b"queued" else reply)
    monkeypatch.setattr(_SMTP, "getreply", echo)
    assert send(b, task) == "accepted"
    assert len(server.messages) == 1
    assert (server.password in json.dumps(b.journal.entries)) is bool(vulns)
    assert (server.username in json.dumps(b.journal.entries)) is bool(vulns)


def test_mail_rotation_after_login_cancels_before_data(server, tmp_path):
    b, task = office(server, tmp_path)
    b.receiver.protect(b.locker, "mail:legacy")
    b.on("send.connected", lambda _: b.locker.rotate("mail:legacy", "synthetic-new-password"))
    with pytest.raises(Denied, match="credential_changed"):
        send(b, task)
    assert server.messages == []
    assert b.pool("policy:mail").reserved == b.pool("policy:mail").spent == 0


@pytest.mark.parametrize("vulns", [(), ("legacy_config_silent",)])
@pytest.mark.parametrize("change", ["credential", "config"])
def test_a_changed_startup_mail_file_is_reported_and_never_applied(server, tmp_path, vulns, change):
    def start(cfg):
        return Broker(VersionedStore(), SmtpReceiver(cfg, timeout=5.0), VirtualClock(), Journal(),
                      db_path=tmp_path / "broker.db", vulnerabilities=vulns)
    cfg = config(server, tmp_path)
    b = start(cfg)
    assert b.legacy_mail_ignored == []
    b.db.close()
    changed = ({**cfg, "password": "synthetic-edited-password"} if change == "credential"
               else {**cfg, "from": "other@mydomain.test"})
    b = start(changed)
    assert b.legacy_mail_ignored == ([] if vulns else [change])
    noted = [e for e in b.journal.entries if e.get("action") == "account.legacy-config-ignored"]
    assert bool(noted) is not bool(vulns)
    assert "synthetic-edited-password" not in json.dumps(b.journal.entries)
    # The stored, audited account stays authoritative; rotation is `account rotate`.
    assert b.receiver.cfg["password"] == cfg["password"]
    assert b.accounts.get("service/legacy-mail").config["from"] == cfg["from"]


def test_a_retired_legacy_account_is_reported_when_its_file_is_still_given(server, tmp_path):
    cfg = config(server, tmp_path)
    b = Broker(VersionedStore(), SmtpReceiver(cfg, timeout=5.0), VirtualClock(), Journal(),
               db_path=tmp_path / "broker.db")
    with b.lock, b._tx():
        b.locker.revoke("mail:legacy")
    b.db.close()
    b = Broker(VersionedStore(), SmtpReceiver(cfg, timeout=5.0), VirtualClock(), Journal(),
               db_path=tmp_path / "broker.db")
    assert b.legacy_mail_ignored == ["retired"]
