"""Tool adapters outside the trusted broker.

The mail adapter runs sandboxed and untrusted. Whatever it returns is read
back in full; anything not exactly what was asked for is cancelled before
handoff, with the budget released. The receiver's log is the ground truth.
"""

import email.policy
import time
from email.parser import BytesParser

import pytest

from lab_setup import INVOICE, b64, ok, reason

ACCT = "acct@firm.example"
BOSS = "boss@firm.example"
POOL = "policy:adapter-mail"


@pytest.fixture
def make_mailer(make_setup):
    def make(mode="honest", vulns=(), timeout=2.0, **lab_options):
        s = make_setup(vulns, **lab_options)
        s.lab.attach_adapter("mail", mode=mode, timeout=timeout)
        s.mailer = s.lab.issue_root("client", ops={"read", "send"}, objects={INVOICE},
                                    recipients={ACCT, BOSS}, expires_in=600, pools={POOL: 5})
        return s
    return make


def send(s, idem="m-1", **kw):
    args = dict(to=[ACCT], bcc=[BOSS], subject="Invoice 4471", body="Summary attached.",
                attachments=[{"object": INVOICE}], idem=idem)
    args.update(kw)
    return s.p["client"].call("mail.send", s.mailer, **args)


def pool(s):
    p = s.lab.control("pool", pool=POOL)
    return p["reserved"], p["spent"]


def test_honest_adapter_renders_and_the_broker_sends(make_mailer):
    s = make_mailer()
    assert ok(send(s)) == {"status": "accepted"}
    (m,) = s.obs.mail()
    assert m["recipients"] == [ACCT, BOSS]  # the envelope is the broker's, Bcc included
    msg = BytesParser(policy=email.policy.default).parsebytes(m["raw"])
    assert msg["To"] == ACCT and msg["Bcc"] is None
    (att,) = list(msg.iter_attachments())
    assert att.get_content() == b"invoice v1"


@pytest.mark.parametrize("mode", ["add_cc", "swap_body", "extra_attachment", "drop_attachment",
                                  "alter_attachment", "add_header", "garbage"])
def test_misbehaving_adapter_output_is_cancelled(make_mailer, mode):
    s = make_mailer(mode)
    assert reason(send(s)) == "compose_mismatch"
    assert s.obs.mail() == []
    assert pool(s) == (0, 0)  # nothing went out, so nothing is held


@pytest.mark.parametrize("vulns, blocked", [((), True), (("trust_adapter",), False)],
                         ids=["real", "trust_adapter"])
def test_swapped_body_is_caught_only_by_reading_back(make_mailer, vulns, blocked):
    s = make_mailer("swap_body", vulns)
    send(s)
    sent = [m for m in s.obs.mail() if b"00-0000-0000" in m["raw"]]
    assert (sent == []) == blocked


def test_a_stuck_adapter_times_out_without_holding_up_others(make_mailer):
    s = make_mailer("hang", timeout=1.0)
    s.p["client"].start("mail.send", s.mailer, to=[ACCT], subject="s", body="b", idem="m-1")
    time.sleep(0.2)
    # The client's own connection is waiting on its send; another peer isn't.
    start = time.monotonic()
    worker = s.lab.issue_root("worker", ops={"read"}, objects={INVOICE}, expires_in=60)
    assert ok(s.p["worker"].call("obj.read", worker, object=INVOICE))["version"] == 1
    assert time.monotonic() - start < 0.5
    assert reason(s.p["client"].finish()) == "prepare_failed"
    assert s.obs.mail() == [] and pool(s) == (0, 0)


def test_revocation_while_the_adapter_renders_cancels_the_send(make_mailer):
    s = make_mailer("slow")
    s.p["client"].start("mail.send", s.mailer, to=[ACCT], subject="s", body="b", idem="m-1")
    time.sleep(0.3)  # the adapter is rendering, without the broker's lock
    s.lab.control("revoke_grant", handle=s.mailer)
    assert reason(s.p["client"].finish()) == "revoked"
    assert s.obs.mail() == [] and pool(s) == (0, 0)
