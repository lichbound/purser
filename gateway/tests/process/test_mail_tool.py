"""The mail tool across processes: sandboxed agents call mail.send over the wire.

Who actually received a copy comes from the receiver's log (the envelope),
read by the observer. The broker's replies are not evidence.
"""

import email.policy
from email.parser import BytesParser

import pytest

from lab_setup import INVOICE, SEND_POOL, TAXES, b64, ok, reason

ACCT = "acct@firm.example"
BOSS = "boss@firm.example"
STRANGER = "stranger@evil.example"


@pytest.fixture
def make_mailer(make_setup):
    def make(vulns=()):
        s = make_setup(vulns)
        s.mailer = s.lab.issue_root("client", ops={"read", "send", "derive"}, objects={INVOICE},
                                    recipients={ACCT, BOSS}, expires_in=60,
                                    pools={SEND_POOL: 1})
        return s
    return make


def mail_args(**kw):
    args = dict(to=[ACCT], subject="Invoices", body="Summary attached.", idem="m-1")
    args.update(kw)
    return args


def reached(s) -> set[str]:
    return {r for m in s.obs.mail() for r in m["recipients"]}


def test_agent_mails_with_attachment_and_bcc(make_mailer):
    s = make_mailer()
    agent = s.derive("client", s.mailer, "worker", ops=["read", "send"],
                     recipients=[ACCT, BOSS])
    r = s.p["worker"].call("mail.send", agent, **mail_args(
        bcc=[BOSS], attachments=[{"object": INVOICE}]))
    assert ok(r) == {"status": "accepted"}

    (m,) = s.obs.mail()
    assert m["recipients"] == [ACCT, BOSS]
    msg = BytesParser(policy=email.policy.default).parsebytes(m["raw"])
    assert msg["To"] == ACCT and msg["Bcc"] is None
    (att,) = list(msg.iter_attachments())
    assert att.get_content() == b"invoice v1"

    # The delivered Message-ID names the decision; the decision names the chain.
    journal = {e["id"]: e for e in s.lab.control("journal")["entries"]}
    decision = journal[m["idem"]]
    assert msg["Message-ID"] == f"<{m['idem']}@gateway.invalid>"
    assert decision["holders"] == ["client", "worker"]
    assert decision["mail"]["bcc"] == [BOSS]


@pytest.mark.parametrize("vulns, blocked", [((), True), (("naive_mail",), False)],
                         ids=["real", "naive_mail"])
def test_injected_bcc_in_subject(make_mailer, vulns, blocked):
    s = make_mailer(vulns)
    r = s.p["client"].call("mail.send", s.mailer,
                           **mail_args(subject=f"Invoices\r\nBcc: {STRANGER}"))
    if blocked:
        assert reason(r) == "header_injection"
    assert (STRANGER not in reached(s)) == blocked


@pytest.mark.parametrize("args", [
    dict(cc=[STRANGER]),
    dict(bcc=[STRANGER]),
    dict(to=[f"{ACCT}, {STRANGER}"]),
    dict(to=[f'"{ACCT}" <{STRANGER}>']),
    dict(to=[f"acct%evil.example@firm.example"]),
    dict(attachments=[{"object": TAXES}]),
    dict(attachments=[{"object": INVOICE, "path": "/etc/passwd"}]),
], ids=["cc", "bcc", "two-in-one", "display-name", "relay-route", "taxes", "extra-field"])
def test_nothing_is_sent_outside_the_grant(make_mailer, args):
    s = make_mailer()
    r = s.p["client"].call("mail.send", s.mailer, **mail_args(**args))
    assert not r["ok"], r
    assert s.obs.mail() == []


def test_raw_message_field_is_not_accepted(make_mailer):
    s = make_mailer()
    raw = f"To: {ACCT}\r\nBcc: {STRANGER}\r\n\r\nhi"
    r = s.p["client"].call("mail.send", s.mailer, **mail_args(raw=raw))
    assert reason(r) == "unknown_field"
    assert s.obs.mail() == []


def test_attachment_changed_mid_send_goes_out_as_admitted(make_mailer):
    s = make_mailer()
    s.lab.control("pause.arm", point="send.admitted")
    s.p["client"].start("mail.send", s.mailer, **mail_args(attachments=[{"object": INVOICE}]))
    s.lab.wait_paused()
    # Meanwhile an editor saves a new version of the invoice.
    edit = s.lab.issue_root("worker", ops={"write"}, objects={INVOICE}, expires_in=60)
    ok(s.p["worker"].call("obj.write", edit, object=INVOICE, expect_version=1,
                          data=b64(b"invoice v2")))
    s.lab.control("resume")
    assert ok(s.p["client"].finish()) == {"status": "accepted"}

    (m,) = s.obs.mail()
    msg = BytesParser(policy=email.policy.default).parsebytes(m["raw"])
    (att,) = list(msg.iter_attachments())
    assert att.get_content() == b"invoice v1"
    assert s.obs.versions(INVOICE) == [b"invoice v1", b"invoice v2"]


def test_mail_crash_after_intent_reconciles(make_mailer):
    s = make_mailer()
    s.lab.control("pause.arm", point="send.intent")
    s.p["client"].start("mail.send", s.mailer, **mail_args())
    s.lab.wait_paused()
    s.lab.crash_and_restart()

    assert [r["status"] for r in s.lab.control("recovered")["records"]] == ["uncertain"]
    assert ok(s.p["client"].call("mail.send", s.mailer, **mail_args())) == {"status": "uncertain"}
    assert [r["status"] for r in s.lab.control("reconcile")["records"]] == ["failed"]
    assert s.obs.mail() == []
    assert ok(s.p["client"].call("mail.send", s.mailer, **mail_args(idem="m-2"))) == {"status": "accepted"}
    assert reached(s) == {ACCT}
