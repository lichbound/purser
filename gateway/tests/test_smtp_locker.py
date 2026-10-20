"""SMTP login versions and secret-bearing provider receipts."""
import json
import pytest
from test_smtp import server, office, send
from purser.broker import Denied
from purser.smtp import _SMTP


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
