"""Real-mail delivery across processes: a confined agent mails through the gateway process,
which submits to a mail server (here a local one) from the configured sender."""

import json
import os
from email import policy
from email.parser import BytesParser

import pytest

from harness.lab import make_certificate
from harness.smtp_service import SmtpService
from lab_setup import ok, reason

SENDER = TO = "me@mydomain.test"


def test_an_agent_mails_through_a_real_mail_server(make_setup, tmp_path):
    cert, key = make_certificate(tmp_path, "smtp")
    server = SmtpService(str(cert), str(key))
    try:
        cfg = tmp_path / "mail.json"
        cfg.write_text(json.dumps({"host": "127.0.0.1", "port": server.port,
                                   "username": server.username, "password": server.password,
                                   "from": SENDER, "ca_file": str(cert)}))
        os.chmod(cfg, 0o600)
        s = make_setup(smtp_config=cfg)
        task = s.lab.issue_root("worker", ops={"send"}, recipients={TO}, expires_in=600,
                                pools={"policy:mail": 1})
        r = ok(s.p["worker"].call("mail.send", task, to=[TO], subject="Hello", body="Hi.",
                                  idem="m-1"))
        assert r["status"] == "accepted" and r["decision"]
        [m] = server.messages
        msg = BytesParser(policy=policy.default).parsebytes(m["raw"])
        assert (m["from"], m["to"], msg["From"]) == (SENDER, [TO], SENDER)
        r = s.p["worker"].call("mail.send", task, to=[TO], subject="Again", body="Hi.", idem="m-2")
        assert reason(r) == "budget_exhausted"
        assert len(server.messages) == 1
    finally:
        server.close()


def test_a_lost_reply_is_settled_by_the_mailbox_copy_after_a_restart(make_setup, tmp_path):
    """D26 across processes: the gateway Bccs its own account, crashes with the
    send uncertain, and after restarting settles it only by finding that copy."""
    from harness.imap_service import ImapService
    cert, key = make_certificate(tmp_path, "mail")
    server = SmtpService(str(cert), str(key))
    mailbox = ImapService(server, str(cert), str(key), owner=SENDER)
    other = "friend@elsewhere.test"
    try:
        cfg = tmp_path / "mail.json"
        cfg.write_text(json.dumps({"host": "127.0.0.1", "port": server.port,
                                   "username": server.username, "password": server.password,
                                   "from": SENDER, "ca_file": str(cert),
                                   "imap_host": "127.0.0.1", "imap_port": mailbox.port}))
        os.chmod(cfg, 0o600)
        s = make_setup(smtp_config=cfg)
        task = s.lab.issue_root("worker", ops={"send"}, recipients={other}, expires_in=600,
                                pools={"policy:mail": 1})
        server.mode = "drop_reply"
        r = ok(s.p["worker"].call("mail.send", task, to=[other], subject="Hi", body="Hi.", idem="m-1"))
        assert r["status"] == "uncertain"
        [m] = server.messages
        assert m["to"] == sorted([other, SENDER])  # the evidence copy, envelope only
        mid = BytesParser(policy=policy.default).parsebytes(m["raw"])["Message-ID"]
        assert mid != f"<{r['decision']}@mydomain.test>"  # not guessable from the decision ID

        s.lab.crash_and_restart()
        assert s.lab.control("pool", pool="policy:mail")["reserved"] == 1
        server.mode = "accept"
        (rec,) = s.lab.control("reconcile")["records"]
        assert rec == {"decision": r["decision"], "status": "accepted"}
        assert mailbox.searches == [mid]
        p = s.lab.control("pool", pool="policy:mail")
        assert (p["reserved"], p["spent"]) == (0, 1)
        assert len(server.messages) == 1  # never resent
    finally:
        mailbox.close()
        server.close()


@pytest.fixture
def mailing(make_setup, tmp_path):
    cert, key = make_certificate(tmp_path, "smtp")
    server = SmtpService(str(cert), str(key))
    cfg = tmp_path / "mail.json"
    cfg.write_text(json.dumps({"host": "127.0.0.1", "port": server.port, "username": server.username,
                               "password": server.password, "from": SENDER, "ca_file": str(cert)}))
    os.chmod(cfg, 0o600)
    s = make_setup(smtp_config=cfg)
    s.server = server
    s.task = s.lab.issue_root("worker", ops={"send"}, recipients={TO}, expires_in=600, pools={"policy:mail": 1})
    s.lab.control("pause.arm", point="send.uploaded")
    s.p["worker"].start("mail.send", s.task, to=[TO], subject="Hello", body="Hi.", idem="m-1")
    assert s.lab.wait_paused()["point"] == "send.uploaded"
    yield s
    server.close()


def test_a_revocation_during_the_upload_stops_the_mail(mailing):
    """Step 62: everything but the message's closing "." has gone, and that's never sent."""
    mailing.lab.control("revoke_grant", handle=mailing.task)
    mailing.lab.control("resume")
    assert reason(mailing.p["worker"].finish()) == "revoked"
    assert mailing.server.messages == []
    assert mailing.lab.control("pool", pool="policy:mail")["reserved"] == 1  # never refunded on a guess


def test_a_crash_during_the_upload_leaves_no_mail_and_an_uncertain_send(mailing):
    records = mailing.lab.crash_and_restart()
    assert [r["status"] for r in (records or mailing.lab.control("recovered")["records"])] == ["uncertain"]
    again = mailing.p["worker"].call("mail.send", mailing.task, to=[TO], subject="Hello", body="Hi.", idem="m-1")
    assert ok(again)["status"] == "uncertain" and mailing.server.messages == []
