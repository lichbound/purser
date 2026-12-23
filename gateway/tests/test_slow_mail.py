"""A slow mail server holds up only its own message (step 62).

The gateway waits for the server three times after logging in: for its answer
to DATA, for it to read the message, and for its reply. None of them may hold
the broker's lock, or a slow provider would delay everyone's revocations. The
mail server's own record shows which messages were ever completed.
"""
import threading
import time

import pytest

from purser.broker import Denied
from test_smtp import TO, office, send, server  # noqa: F401  (server is a fixture)

BIG = 3_000_000  # more than the sockets between them buffer, so the server's reading matters


def big_mail(b, idem="big-1"):
    b.store.create("obj-big", b"x" * BIG)
    b.big = b.issue_root("agent", ops={"send", "read"}, recipients={TO}, objects=["obj-big"],
                         expires_in=600, pools={"policy:big": 3})
    return lambda: b.mail_send("agent", b.big, to=[TO], subject="Big", body="b", idem=idem,
                               attachments=[{"object": "obj-big"}])


@pytest.mark.parametrize("slow", ["data_delay", "read_delay"])
@pytest.mark.parametrize("vulns", [(), ("upload_under_lock",)], ids=["real", "upload_under_lock"])
def test_a_revocation_doesnt_wait_for_a_slow_mail_server(server, tmp_path, vulns, slow):
    b, _ = office(server, tmp_path, timeout=20.0)
    b.vulns = frozenset(vulns)
    other = b.issue_root("agent", ops={"send"}, recipients={TO}, expires_in=600, pools={"policy:o": 1})
    setattr(server, slow, 2.0)
    mail, uploading, result = big_mail(b), threading.Event(), {}
    stage = b.receiver.stage_mail

    def watched(recipients, raw, idem):
        submission = stage(recipients, raw, idem)
        upload = submission.upload

        def announce():
            uploading.set()
            upload()
        submission.upload = announce
        return submission
    b.receiver.stage_mail = watched
    sender = threading.Thread(target=lambda: result.update(status=mail()))
    sender.start()
    assert uploading.wait(10)
    time.sleep(0.2)
    started = time.monotonic()
    b.revoke_grant(other)
    waited = time.monotonic() - started
    sender.join(20)
    assert result == {"status": "accepted"} and len(server.messages) == 1  # slow, but it went
    if vulns:
        assert waited > 1.0
    else:
        assert waited < 0.5


@pytest.mark.parametrize("vulns", [(), ("no_upload_recheck",)], ids=["real", "no_upload_recheck"])
@pytest.mark.parametrize("ending", ["revoked", "expired"])
def test_authority_that_ends_during_the_upload_stops_the_mail(server, tmp_path, vulns, ending):
    b, task = office(server, tmp_path)
    b.vulns = frozenset(vulns)
    b.on("send.uploaded", lambda _: b.revoke_grant(task) if ending == "revoked" else b.clock.advance(601))
    if vulns:
        assert send(b, task) == "accepted" and len(server.messages) == 1
        return
    with pytest.raises(Denied, match=ending) as denied:
        send(b, task)
    deadline = time.monotonic() + 2  # at once: the phase deadline would only hang up after 5 s
    while not server.aborted and time.monotonic() < deadline:
        time.sleep(0.02)
    # The server had the text but never its end, so it had no message to deliver. And the
    # gateway hung up rather than say goodbye: inside a message, QUIT is one more line of it.
    assert server.messages == [] and len(server.aborted) == 1
    assert b"first real mail" in server.aborted[0] and b"quit" not in server.aborted[0].lower()
    # That the server dropped it is the server's word, so nothing is refunded.
    assert (b.pool("policy:mail").reserved, b.pool("policy:mail").spent) == (1, 0)
    outcome = [e for e in b.journal.entries if e["kind"] == "outcome"][-1]
    assert (outcome["status"], outcome["reason"]) == ("uncertain", ending)
    assert denied.value.decision


def test_a_mail_stopped_during_its_upload_is_never_resent(server, tmp_path):
    b, task = office(server, tmp_path)
    clock = {"stop": True}
    b.on("send.uploaded", lambda _: clock.pop("stop", None) and b.revoke_grant(task))
    with pytest.raises(Denied, match="revoked"):
        send(b, task)
    b.reconcile()
    assert server.messages == [] and b.pool("policy:mail").reserved == 1


def test_a_server_that_refuses_to_start_the_message_is_a_failure(server, tmp_path):
    server.mode = "refuse_start"
    b, task = office(server, tmp_path)
    assert send(b, task) == "failed"
    assert server.messages == server.aborted == [] and b.pool("policy:mail").reserved == 0


def test_a_connection_lost_during_the_upload_is_uncertain(server, tmp_path):
    server.mode = "drop_upload"
    b, _ = office(server, tmp_path)
    assert big_mail(b)() == "uncertain"
    assert server.messages == [] and b.pool("policy:big").reserved == 1  # never refunded on a guess


def test_the_upload_and_the_reply_share_one_deadline(server, tmp_path):
    """`effect_seconds` promises clients a bound: the upload mustn't add a phase to it."""
    b, _ = office(server, tmp_path, timeout=1.5)
    server.read_delay, server.reply_delay = 1.0, 0.0
    server.trickle_final = 0.1  # 1.2 s for the reply; with the reading, past 1.5 s
    started = time.monotonic()
    assert big_mail(b)() == "uncertain"
    assert time.monotonic() - started < 2.6
