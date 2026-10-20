"""Mail's receipt and evidence contract (D26), against a local mail server and mailbox.

The server's reply to a message is its receipt. The gateway Bccs one copy
to the sending account, with a Message-ID part nobody sees before handoff,
and settles an uncertain send only by finding that copy over IMAP and
reading it back in full. Not finding it settles nothing, and mail is never
resent. Each protection has a vulnerable build the attack succeeds on.
"""

import json
import os
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from types import SimpleNamespace

import pytest

from harness.imap_service import ImapService
from harness.lab import make_certificate
from harness.smtp_service import SmtpService
from purser import mail
from purser.broker import Broker
from purser.clock import VirtualClock
from purser.journal import Journal
from purser.smtp import SmtpReceiver, load_config
from purser.store import VersionedStore

SENDER, TO = "me@mydomain.test", "friend@elsewhere.test"
POOL = "policy:mail"


@pytest.fixture
def lab(tmp_path):
    cert, key = make_certificate(tmp_path, "mail")
    smtp = SmtpService(str(cert), str(key))
    imap = ImapService(smtp, str(cert), str(key), owner=SENDER)
    yield SimpleNamespace(smtp=smtp, imap=imap, ca=str(cert), tmp=tmp_path)
    imap.close()
    smtp.close()


def config(lab, imap=True, **extra):
    cfg = {"host": "127.0.0.1", "port": lab.smtp.port, "username": lab.smtp.username,
           "password": lab.smtp.password, "from": SENDER, "ca_file": lab.ca,
           **({"imap_host": "127.0.0.1", "imap_port": lab.imap.port} if imap else {}), **extra}
    path = lab.tmp / "mail.json"
    path.write_text(json.dumps(cfg))
    os.chmod(path, 0o600)
    return load_config(path)


def office(lab, vulns=(), imap=True):
    b = Broker(VersionedStore(), SmtpReceiver(config(lab, imap), timeout=5.0), VirtualClock(),
               Journal(), vulnerabilities=vulns)
    b.mail_from = SENDER
    b.register_peer("agent")
    task = b.issue_root("agent", ops={"send"}, recipients={TO}, expires_in=600, pools={POOL: 3})
    return b, task


def send(b, task, idem="m-1"):
    return b.mail_send("agent", task, to=[TO], subject="Report", body="All done.", idem=idem)


def pool(b):
    p = b.pool(POOL)
    return p.reserved, p.spent


def evidence_id(b, did):
    return b.db.execute("SELECT message_id FROM mail_evidence WHERE decision = ?", (did,)).fetchone()[0]


def copy_of(sent: bytes, **changes) -> bytes:
    """A message as an outsider might write it: the same fields, some changed."""
    msg = BytesParser(policy=policy.default).parsebytes(sent)
    forged = EmailMessage(policy=policy.SMTP)
    for name in ("From", "To", "Subject", "Message-ID"):
        forged[name] = changes.get(name, str(msg[name]))
    forged.set_content(changes.get("body", msg.get_content()))
    return forged.as_bytes()


# ---- the receipt and the evidence copy -------------------------------------

def test_an_accepted_send_keeps_the_servers_receipt(lab):
    b, task = office(lab)
    assert send(b, task) == "accepted"
    did = b.decision_for(task, "m-1")
    [answer] = [e for e in b.status_for("agent", task, did) if e["kind"] == "mail_answer"]
    assert answer["receipt"] == "250 queued"
    assert pool(b) == (0, 1)
    assert lab.imap.searches == []  # an accepted send needs no lookup


def test_the_evidence_copy_goes_to_the_sender_only_in_the_envelope(lab):
    b, task = office(lab)
    assert send(b, task) == "accepted"
    [m] = lab.smtp.messages
    assert m["to"] == sorted([TO, SENDER])
    msg = BytesParser(policy=policy.default).parsebytes(m["raw"])
    assert msg["To"] == TO and msg.get_all("Bcc") is None and msg.get_all("Cc") is None


def test_without_imap_there_is_no_evidence_copy(lab):
    b, task = office(lab, imap=False)
    assert send(b, task) == "accepted"
    [m] = lab.smtp.messages
    did = b.decision_for(task, "m-1")
    assert m["to"] == [TO]
    assert BytesParser(policy=policy.default).parsebytes(m["raw"])["Message-ID"] == f"<{did}@mydomain.test>"


@pytest.mark.parametrize("vulns", [(), ("evidence_guessable",)], ids=["real", "evidence_guessable"])
def test_the_message_id_has_a_part_agents_never_see(lab, vulns):
    b, task = office(lab, vulns)
    assert send(b, task) == "accepted"
    did = b.decision_for(task, "m-1")
    mid = BytesParser(policy=policy.default).parsebytes(lab.smtp.messages[0]["raw"])["Message-ID"]
    assert mid == evidence_id(b, did)
    guessable = mid == f"<{did}@mydomain.test>"
    assert guessable is bool(vulns)
    # Nothing an agent can read carries it.
    assert mid not in json.dumps(b.status_for("agent", task, did))


# ---- settling an uncertain send by evidence ---------------------------------

def test_a_lost_reply_is_settled_by_the_mailbox_copy(lab):
    lab.smtp.mode = "drop_reply"
    b, task = office(lab)
    assert send(b, task) == "uncertain"
    assert pool(b) == (1, 0)
    did = b.decision_for(task, "m-1")
    assert b.reconcile() == [{"decision": did, "status": "accepted"}]
    assert pool(b) == (0, 1)
    assert lab.imap.searches == [evidence_id(b, did)]
    assert lab.imap.opened == ["EXAMINE"]  # read-only: nothing marked or moved
    [outcome] = [e for e in b.status(did) if e["kind"] == "outcome" and e.get("reconciled")]
    assert outcome["evidence"] == "mailbox_copy"
    assert len(lab.smtp.messages) == 1  # looked up, never resent
    assert b.reconcile() == []  # settled once


@pytest.mark.parametrize("vulns", [(), ("absence_refunds",)], ids=["real", "absence_refunds"])
def test_a_missing_copy_settles_nothing(lab, vulns):
    lab.smtp.mode = "lose"
    b, task = office(lab, vulns)
    assert send(b, task) == "uncertain"
    made = b.reconcile()
    assert lab.imap.searches  # it did look
    if vulns:
        assert [r["status"] for r in made] == ["failed"] and pool(b) == (0, 0)
    else:
        assert made == [] and pool(b) == (1, 0)  # still uncertain, budget held
    assert lab.smtp.messages == []  # and nothing was resent


def test_a_copy_that_arrives_late_settles_later(lab):
    lab.smtp.mode = "drop_reply"
    b, task = office(lab)
    assert send(b, task) == "uncertain"
    lab.imap.mode = "hide"
    assert b.reconcile() == [] and pool(b) == (1, 0)
    lab.imap.mode = "accept"
    assert [r["status"] for r in b.reconcile()] == ["accepted"] and pool(b) == (0, 1)


def test_an_unreachable_mailbox_settles_nothing(lab):
    lab.smtp.mode = "drop_reply"
    b, task = office(lab)
    assert send(b, task) == "uncertain"
    lab.imap.mode = "down"
    assert b.reconcile() == [] and pool(b) == (1, 0)


def test_the_mailbox_certificate_is_checked_before_the_password(lab):
    lab.smtp.mode = "drop_reply"
    b, task = office(lab)
    assert send(b, task) == "uncertain"
    (lab.tmp / "other").mkdir()
    other, _ = make_certificate(lab.tmp / "other", "other")
    account = b.accounts.get("service/legacy-mail")
    cfg = {**account.config, "ca_file": str(other)}  # not the mailbox's certificate
    b.db.execute("UPDATE accounts SET config=? WHERE name=?", (json.dumps(cfg), account.name))
    assert b.reconcile() == [] and pool(b) == (1, 0)
    assert lab.imap.logins == 0


def test_the_mailbox_login_is_checked(lab):
    lab.smtp.mode = "drop_reply"
    b, task = office(lab)
    assert send(b, task) == "uncertain"
    lab.smtp.password = "changed-since"
    assert b.reconcile() == [] and pool(b) == (1, 0)


# ---- forged evidence ---------------------------------------------------------

@pytest.mark.parametrize("vulns", [(), ("evidence_guessable",)], ids=["real", "evidence_guessable"])
def test_a_forged_copy_under_the_decision_id_settles_nothing(lab, vulns):
    """An agent knows its decision ID. It mails a copy of what it asked for, under
    that ID, to the sender's mailbox, so a send that never went out looks accepted."""
    lab.smtp.mode = "lose"
    b, task = office(lab, vulns)
    assert send(b, task) == "uncertain"
    did = b.decision_for(task, "m-1")
    sent = b._mail_evidence(did)["raw"]
    lab.imap.inject(copy_of(sent, **{"Message-ID": f"<{did}@mydomain.test>"}))
    made = b.reconcile()
    assert [r["status"] for r in made] == (["accepted"] if vulns else [])
    assert pool(b) == ((0, 1) if vulns else (1, 0))


@pytest.mark.parametrize("vulns", [(), ("evidence_unchecked",)], ids=["real", "evidence_unchecked"])
@pytest.mark.parametrize("change", [{"body": "Something else."}, {"To": "other@elsewhere.test"},
                                    {"Subject": "Not the report"}], ids=["body", "to", "subject"])
def test_a_copy_that_differs_settles_nothing(lab, vulns, change):
    lab.smtp.mode = "lose"
    b, task = office(lab, vulns)
    assert send(b, task) == "uncertain"
    sent = b._mail_evidence(b.decision_for(task, "m-1"))["raw"]
    lab.imap.inject(copy_of(sent, **change))
    made = b.reconcile()
    assert [r["status"] for r in made] == (["accepted"] if vulns else [])


def test_provider_headers_on_the_copy_are_fine():
    req = mail.MailRequest((TO,), (), (), "Report", "All done.", ())
    sent = mail.compose(req, [], "d-0001.ab", SENDER)
    delivered = (b"Return-Path: <me@mydomain.test>\r\nReceived: from x by y\r\n"
                 b"DKIM-Signature: v=1; a=rsa-sha256; d=mydomain.test\r\n" + sent)
    assert mail.same_message(delivered, sent) is None
    twice = sent.replace(b"Subject:", b"Subject: Report\r\nSubject:", 1)
    assert mail.same_message(twice, sent) == "subject differs"


# ---- crashes, approvals, config ------------------------------------------------

def test_a_crash_before_the_reply_is_settled_by_the_copy(lab, tmp_path):
    """The evidence record is durable, written before handoff, so it survives a restart."""
    lab.smtp.mode = "drop_reply"
    db = tmp_path / "state.sqlite"

    def broker():
        b = Broker(VersionedStore(), SmtpReceiver(config(lab), timeout=5.0), VirtualClock(),
                   Journal(), db_path=str(db))
        b.mail_from = SENDER
        return b

    b = broker()
    b.register_peer("agent")
    task = b.issue_root("agent", ops={"send"}, recipients={TO}, expires_in=600, pools={POOL: 3})
    assert send(b, task) == "uncertain"
    did = b.decision_for(task, "m-1")
    b.db.close()
    b = broker()
    assert b.reconcile() == [{"decision": did, "status": "accepted"}]
    assert pool(b) == (0, 1)


def test_the_broker_shows_the_evidence_copy_for_approval(lab):
    b, task = office(lab)
    b.register_human("person", None)
    aid = b.approval_request("agent", task, "mail.send",
                             {"to": ["boss@elsewhere.test"], "subject": "Report", "body": "All done."})["approval"]
    row = b._approval(aid)
    shown = b._display(row, b._grant(row["requester"])).splitlines()
    assert f"Evidence: a copy also goes to {SENDER}" in shown


def test_the_approval_text_names_the_evidence_copy():
    from purser import display
    text = display.render("mail.send", {"to": [TO], "cc": [], "bcc": [], "subject": "Report",
                                        "attachments": []}, {"body": "All done."}, ["person", "agent"],
                          evidence_copy=SENDER)
    assert f"Evidence: a copy also goes to {SENDER}" in text.splitlines()
    plain = display.render("mail.send", {"to": [TO], "cc": [], "bcc": [], "subject": "Report",
                                         "attachments": []}, {"body": "All done."}, ["person", "agent"])
    assert "Evidence" not in plain


def test_imap_config_is_checked(lab):
    with pytest.raises(ValueError, match="need imap_host"):
        config(lab, imap=False, imap_port=993)
    with pytest.raises(ValueError, match="IMAP field"):
        config(lab, imap_folder='INBOX" UID 1')
    cfg = config(lab)
    assert cfg["imap_folder"] == "INBOX"
