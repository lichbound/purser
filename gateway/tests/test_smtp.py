"""Real mail delivery through a mail server, tested against a local one.

The broker composes and checks the message as always; the mail server
gets exactly that message, from the configured sender, to the envelope the
broker chose. Outcomes follow the commit path: a refusal before the
message is sent is a failure (nothing went out), a lost reply after it is
uncertain.
"""

import json
import os
import ssl
from email import policy
from email.parser import BytesParser

import pytest

from harness.lab import make_certificate
from harness.smtp_service import SmtpService
from purser.broker import Broker
from purser.clock import VirtualClock
from purser.journal import Journal
from purser.receiver import LostAck, Rejected
from purser.smtp import SmtpReceiver, _data, load_config
from purser.store import VersionedStore

SENDER, TO = "me@mydomain.test", "me@mydomain.test"


@pytest.fixture
def server(tmp_path):
    cert, key = make_certificate(tmp_path, "smtp")
    s = SmtpService(str(cert), str(key))
    s.ca = str(cert)
    yield s
    s.close()


def config(server, tmp_path, **extra):
    cfg = {"host": "127.0.0.1", "port": server.port, "username": server.username,
           "password": server.password, "from": SENDER, "ca_file": server.ca, **extra}
    path = tmp_path / "mail.json"
    path.write_text(json.dumps(cfg))
    os.chmod(path, 0o600)
    return load_config(path)


def office(server, tmp_path, timeout=5.0):
    b = Broker(VersionedStore(), SmtpReceiver(config(server, tmp_path), timeout=timeout),
               VirtualClock(), Journal())
    b.mail_from = SENDER
    b.register_peer("agent")
    task = b.issue_root("agent", ops={"send"}, recipients={TO}, expires_in=600,
                        pools={"policy:mail": 3})
    return b, task


def send(b, task, idem="m-1", body="Purser's first real mail."):
    return b.mail_send("agent", task, to=[TO], subject="Hello from Purser", body=body, idem=idem)


def test_a_mail_is_submitted_exactly_as_composed(server, tmp_path):
    b, task = office(server, tmp_path)
    assert send(b, task, body="Line one.\n.\nA line that is just a dot.") == "accepted"
    [m] = server.messages
    assert (m["from"], m["to"]) == (SENDER, [TO])
    msg = BytesParser(policy=policy.default).parsebytes(m["raw"])
    assert msg["From"] == SENDER and msg["To"] == TO and msg["Subject"] == "Hello from Purser"
    assert msg["Message-ID"].endswith("@mydomain.test>")  # the sender's domain, not .invalid
    assert ".\nA line that is just a dot." in msg.get_content().replace("\r\n", "\n")
    assert b.pool("policy:mail").spent == 1


def test_a_refused_recipient_is_a_failure_and_costs_nothing(server, tmp_path):
    server.mode = "refuse_rcpt"
    b, task = office(server, tmp_path)
    assert send(b, task) == "failed"
    assert server.messages == [] and b.pool("policy:mail").spent == 0
    assert b.pool("policy:mail").reserved == 0


def test_a_refused_message_is_a_failure(server, tmp_path):
    server.mode = "refuse_data"
    b, task = office(server, tmp_path)
    assert send(b, task) == "failed"
    assert b.pool("policy:mail").reserved == 0


def test_a_lost_reply_after_the_message_is_uncertain_and_keeps_its_budget(server, tmp_path):
    server.mode = "drop_reply"
    b, task = office(server, tmp_path)
    assert send(b, task) == "uncertain"
    assert len(server.messages) == 1  # it did arrive
    assert b.pool("policy:mail").reserved == 1
    assert b.reconcile() == []  # mail can't be asked "did you get it?": it stays uncertain


def test_a_wrong_password_sends_nothing(server, tmp_path):
    b, task = office(server, tmp_path)
    server.password = "changed-since"  # the gateway's credential is now wrong
    assert send(b, task) == "failed" and server.messages == []


def test_the_server_certificate_is_checked(server, tmp_path):
    (tmp_path / "other").mkdir()
    other, _ = make_certificate(tmp_path / "other", "other")
    cfg = config(server, tmp_path, ca_file=str(other))
    with pytest.raises(Rejected):  # not ours: nothing is sent, the password included
        SmtpReceiver(cfg).deliver_mail([TO], b"Subject: x\r\n\r\nx", "d-1")
    assert server.messages == []


def test_a_repeat_with_the_same_id_sends_once(server, tmp_path):
    b, task = office(server, tmp_path)
    assert send(b, task) == "accepted" and send(b, task) == "accepted"
    assert len(server.messages) == 1


def test_the_config_file_must_be_private(server, tmp_path):
    config(server, tmp_path)
    path = tmp_path / "mail.json"
    os.chmod(path, 0o644)
    with pytest.raises(ValueError, match="chmod 600"):
        load_config(path)
    os.chmod(path, 0o600)
    path.write_text(json.dumps({**json.loads(path.read_text()), "extra": 1}))
    with pytest.raises(ValueError):
        load_config(path)


def test_plain_sends_arent_mail(server, tmp_path):
    with pytest.raises(Rejected):
        SmtpReceiver(config(server, tmp_path)).deliver("acct", b"x", "d-1")


def test_dot_stuffing_and_line_endings():
    assert _data(b"a\n.b\r\n..c") == b"a\r\n..b\r\n...c\r\n.\r\n"


def test_the_password_never_travels_unencrypted(server, tmp_path):
    """A server (or someone in between) that offers no STARTTLS gets no login at all."""
    server.mode = "no_starttls"
    b, task = office(server, tmp_path)
    assert send(b, task) == "failed"
    assert server.cleartext_logins == 0 and server.messages == []
