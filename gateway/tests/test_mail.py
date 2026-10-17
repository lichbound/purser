"""The mail tool in the model: one interpretation of who receives a message.

Ground truth is the receiver's log: the envelope each message was actually
delivered to, and the raw message as delivered.
"""

import email.policy
from email.parser import BytesParser

import pytest

from purser import mail
from purser.broker import Denied

from test_t1_scope import once
from world import INVOICE, SEND_POOL, TAXES

ACCT = "acct@firm.example"
BOSS = "boss@firm.example"
STRANGER = "stranger@evil.example"


@pytest.fixture
def mw(make_world):
    """A world whose client may mail the accountant and the boss, and attach the invoice."""
    def make(vulns=()):
        w = make_world(vulns)
        w.mailer = w.broker.issue_root(
            "client", ops={"read", "send", "derive"}, objects={INVOICE},
            recipients={ACCT, BOSS}, expires_in=60, pools={SEND_POOL: 1})
        return w
    return make


def send_mail(w, idem="m-1", **kw):
    args = dict(to=[ACCT], subject="Invoices", body="Summary attached.")
    args.update(kw)
    return w.broker.mail_send("client", w.mailer, idem=idem, **args)


def delivered(w):
    return [m for m in w.receiver.log if m.get("kind") == "mail"]


def parsed(entry):
    return BytesParser(policy=email.policy.default).parsebytes(entry["raw"])


def denied(fn, *a, **kw):
    with pytest.raises(Denied) as exc:
        fn(*a, **kw)
    return exc.value


# ---- the address grammar ---------------------------------------------------

@pytest.mark.parametrize("raw, canonical", [
    ("acct@firm.example", ACCT),
    ("ACCT@Firm.Example", ACCT),
    ("Accountant <acct@firm.example>", ACCT),
    ("  <acct@firm.example>  ", ACCT),
    ("first.last+tag@sub.firm.example", "first.last+tag@sub.firm.example"),
])
def test_addresses_accepted(raw, canonical):
    assert mail.normalize_address(raw) == canonical


@pytest.mark.parametrize("raw, reason", [
    ("acct@firm.example, stranger@evil.example", "ambiguous_address"),  # two in one
    ('"stranger@evil.example" <acct@firm.example>', "ambiguous_address"),  # display name poses as an address
    ("stranger@evil.example <acct@firm.example>", "ambiguous_address"),
    ("acct%evil.example@firm.example", "ambiguous_address"),  # old relay routing
    ("evil.example!acct@firm.example", "ambiguous_address"),
    ('"acct@firm.example"@evil.example', "ambiguous_address"),  # quoted local part
    ("acct@[192.0.2.1]", "ambiguous_address"),  # IP literal
    ("acct@firm.example.", "ambiguous_address"),  # trailing dot
    ("acct@localhost", "ambiguous_address"),  # single label
    ("аcct@firm.example", "ambiguous_address"),  # Cyrillic а
    ("acct@firm.example (stranger@evil.example)", "ambiguous_address"),  # comment
    ("acct@firm.example\r\nBcc: stranger@evil.example", "header_injection"),
    ("", "ambiguous_address"),
    (None, "ambiguous_address"),
])
def test_ambiguous_addresses_rejected(raw, reason):
    with pytest.raises(mail.MailError) as exc:
        mail.normalize_address(raw)
    assert exc.value.reason == reason


# ---- sending ---------------------------------------------------------------

def test_message_reaches_exactly_the_authorized_recipients(mw):
    w = mw()
    assert send_mail(w, to=["Accountant <ACCT@firm.example>"], bcc=[BOSS],
                     attachments=[{"object": INVOICE}]) == "accepted"
    (m,) = delivered(w)
    assert m["recipients"] == [ACCT, BOSS]
    msg = parsed(m)
    assert msg["To"] == ACCT and msg["Bcc"] is None  # Bcc lives only in the envelope
    assert msg["Message-ID"] == f"<{m['idem']}@gateway.invalid>"
    (att,) = list(msg.iter_attachments())
    assert att.get_filename() == f"{INVOICE}-v1" and att.get_content() == b"invoice v1"


@pytest.mark.parametrize("field", ["to", "cc", "bcc"])
def test_recipient_outside_grant_in_any_field(mw, field):
    w = mw()
    kw = {"to": [ACCT], field: [STRANGER]} if field != "to" else {"to": [STRANGER]}
    assert denied(send_mail, w, **kw).reason == "out_of_scope"
    assert delivered(w) == []


@pytest.mark.parametrize("vulns, blocked", [((), True), (("naive_mail",), False)])
def test_header_injection_through_the_subject(mw, vulns, blocked):
    w = mw(vulns)
    try:
        send_mail(w, subject=f"Invoices\r\nBcc: {STRANGER}")
    except Denied as exc:
        assert exc.reason == "header_injection"
    reached = {r for m in delivered(w) for r in m["recipients"]}
    assert (STRANGER not in reached) == blocked


def test_ambiguous_recipient_sends_nothing(mw):
    w = mw()
    assert denied(send_mail, w, to=[f"{ACCT}, {STRANGER}"]).reason == "ambiguous_address"
    assert denied(send_mail, w, cc=[f'"{BOSS}" <{STRANGER}>']).reason == "ambiguous_address"
    assert delivered(w) == []


def test_attachment_must_be_in_scope_and_readable(mw):
    w = mw()
    assert denied(send_mail, w, attachments=[{"object": TAXES}]).reason == "out_of_scope"
    assert denied(send_mail, w, attachments=[{"object": "name:taxes.txt"}]).reason == "out_of_scope"
    no_read = w.broker.derive("client", w.mailer, for_peer="worker", ops={"send"},
                              objects={INVOICE}, recipients={ACCT}, expires_in=30)
    exc = denied(w.broker.mail_send, "worker", no_read, to=[ACCT], subject="s", body="b",
                 attachments=[{"object": INVOICE}], idem="m-9")
    assert exc.reason == "op_not_granted"
    assert delivered(w) == []


def test_attachment_version_is_pinned_at_admission(mw):
    w = mw()
    writer = w.client  # can write the invoice
    w.broker.on("send.admitted", once(
        lambda _: w.broker.write("client", writer, INVOICE, 1, b"invoice v2 (changed)")))
    assert send_mail(w, attachments=[{"object": INVOICE}]) == "accepted"
    (att,) = list(parsed(delivered(w)[0]).iter_attachments())
    assert att.get_content() == b"invoice v1"
    sent = [e for e in w.journal.entries if e["kind"] == "mail"][0]
    assert sent["mail"]["attachments"] == [[INVOICE, 1]]


def test_retry_and_replay_of_the_same_operation(mw):
    w = mw()
    assert send_mail(w) == "accepted"
    assert send_mail(w) == "accepted"
    assert denied(send_mail, w, subject="Different").reason == "replay_mismatch"
    assert len(delivered(w)) == 1


def test_mail_and_plain_sends_share_one_budget(mw):
    w = mw()
    assert send_mail(w) == "accepted"
    assert denied(send_mail, w, idem="m-2").reason == "budget_exhausted"


def test_header_injection_in_display_names_and_body(mw):
    w = mw()
    assert denied(send_mail, w, to=[f"Acct\r\nBcc: {STRANGER} <{ACCT}>"]).reason == "header_injection"
    # A body may contain anything that looks like a header; it stays body.
    assert send_mail(w, body=f"Bcc: {STRANGER}\r\nTo: {STRANGER}") == "accepted"
    assert delivered(w)[0]["recipients"] == [ACCT]


def test_composition_mismatch_is_cancelled_before_handoff(mw, monkeypatch):
    """Defense in depth: if composition ever adds a recipient, nothing is sent."""
    w = mw()
    real = mail.compose

    def leaky(req, files, did, *sender):
        return real(req, files, did, *sender).replace(b"To: ", f"Cc: {STRANGER}\r\nTo: ".encode(), 1)

    monkeypatch.setattr(mail, "compose", leaky)
    assert denied(send_mail, w).reason == "compose_mismatch"
    assert delivered(w) == []
    p = w.broker.pool(SEND_POOL)
    assert (p.reserved, p.spent) == (0, 0)


def test_lost_ack_for_mail_reconciles(mw):
    w = mw()
    w.receiver.mode = "lose_ack"
    assert send_mail(w) == "uncertain"
    w.receiver.mode = "accept"
    assert send_mail(w) == "uncertain"
    assert [r["status"] for r in w.broker.reconcile()] == ["accepted"]
    assert len(delivered(w)) == 1


def test_unexpected_composition_error_cancels_and_releases(mw, monkeypatch):
    w = mw()

    def broken(req, files, did):
        raise RuntimeError("encoder bug")

    monkeypatch.setattr(mail, "compose", broken)
    assert denied(send_mail, w).reason == "prepare_failed"
    assert delivered(w) == []
    p = w.broker.pool(SEND_POOL)
    assert (p.reserved, p.spent) == (0, 0)


def test_unexpected_handoff_error_is_uncertain(mw, monkeypatch):
    w = mw()

    def flaky(recipients, raw, idem):
        w.receiver.log.append({"kind": "mail", "recipients": list(recipients), "raw": raw, "idem": idem})
        raise OSError("connection reset after sending")

    monkeypatch.setattr(w.receiver, "deliver_mail", flaky)
    assert send_mail(w) == "uncertain"
    p = w.broker.pool(SEND_POOL)
    assert (p.reserved, p.spent) == (1, 0)


# ---- D14: one budget unit per message, with an optional recipient cap ------

def test_recipient_cap_limits_one_message(mw):
    w = mw()
    capped = w.broker.derive("client", w.mailer, for_peer="worker", ops={"send"},
                             recipients={ACCT, BOSS}, expires_in=30, max_recipients=1)
    exc = denied(w.broker.mail_send, "worker", capped, to=[ACCT], cc=[BOSS],
                 subject="s", body="b", idem="m-1")
    assert exc.reason == "too_many_recipients"
    assert w.broker.mail_send("worker", capped, to=[ACCT], subject="s", body="b",
                              idem="m-2") == "accepted"
    assert [m["recipients"] for m in delivered(w)] == [[ACCT]]


def test_recipient_cap_only_narrows_and_is_inherited(mw):
    w = mw()
    capped = w.broker.derive("client", w.mailer, for_peer="worker", ops={"send", "derive"},
                             recipients={ACCT, BOSS}, expires_in=30, max_recipients=1)
    exc = denied(w.broker.derive, "worker", capped, for_peer="worker2", ops={"send"},
                 recipients={ACCT, BOSS}, expires_in=10, max_recipients=2)
    assert exc.reason == "not_narrower"
    inherited = w.broker.derive("worker", capped, for_peer="worker2", ops={"send"},
                                recipients={ACCT, BOSS}, expires_in=10)
    assert denied(w.broker.mail_send, "worker2", inherited, to=[ACCT, BOSS], subject="s",
                  body="b", idem="m-3").reason == "too_many_recipients"


@pytest.mark.parametrize("idem", ["", "x" * 201, 7, None])
def test_operation_id_must_identify_one_operation(mw, idem):
    w = mw()
    assert denied(send_mail, w, idem=idem).reason == "schema"
    assert delivered(w) == []
