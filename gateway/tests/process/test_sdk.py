"""The agent-side SDK (D27) against the real gateway process, over pinned TLS.

The SDK shares nothing with the gateway but the wire protocol. Its second
client, the expense filer (sdk/examples/expense_filer.py), runs as its own
process: killed mid-effect and rerun, it must file once and mail once, as
the expense API's log and the receiver's log show. Each SDK protection has
a client-side vulnerable control the attack gets through.
"""

import base64
import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from harness.http_service import Service
from lab_setup import ok
from purser import display
from purser.remote import approval_message

SDK = Path(__file__).resolve().parents[2] / "sdk"
sys.path.insert(0, str(SDK))
from purser_client import (CertificateRefused, Client, Denied, ReplyLost,  # noqa: E402
                           Unsupported, enroll, stable_id)

FILER = SDK / "examples" / "expense_filer.py"
RECEIPT = "obj-receipt"
ACCT, BOSS = "acct@firm.example", "boss@firm.example"
TOKEN = "Bearer sk_live_expenses_0123456789"
POOL = "policy:expenses"


@pytest.fixture
def api():
    s = Service()
    yield s
    s.close()


def build(make_setup, api, tmp_path, **lab_options):
    s = make_setup(tls=True, http_timeout=2.0, **lab_options)
    s.api, s.tmp = api, tmp_path
    s.gateway = f"127.0.0.1:{s.lab.remote_port}"
    s.lab.create(RECEIPT, b"Taxi to the airport, 42.50 EUR", "receipt.txt")
    s.lab.control("http.credential", origin=api.origin, header="Authorization", value=TOKEN,
                  idempotent=True)
    endpoint = f"POST {api.origin}/v1/expenses"
    stripe = f"POST {api.origin}/v1/invoiceitems"  # Stripe's path, served by the lab here
    s.person_key = s.lab.register_person("client")
    s.person = s.lab.issue_root("client", ops={"read", "send", "derive", "http"}, objects={RECEIPT},
                                recipients={ACCT, BOSS}, endpoints={endpoint, stripe}, expires_in=3600,
                                pools={POOL: 6})
    s.agent = ok(s.p["client"].call("handle.derive", s.person, **{"for": "service"},
                                    ops=["read", "send", "derive", "http"], objects=[RECEIPT],
                                    recipients=[ACCT, BOSS], endpoints=[endpoint, stripe],
                                    expires_in=3000))["handle"]
    s.invite = ok(s.p["service"].call("agent.invite", s.agent, name="filer",
                                      ops=["read", "send", "derive", "http"], objects=[RECEIPT],
                                      recipients=[ACCT], endpoints=[endpoint, stripe], expires_in=1800))
    return s


@pytest.fixture
def desk(make_setup, api, tmp_path):
    s = build(make_setup, api, tmp_path)
    s.identity = enroll(s.gateway, code=s.invite["code"], fingerprint=s.invite["certificate_sha256"])
    s.identity_path = tmp_path / "filer.json"
    s.identity.save(s.identity_path)
    return s


def wait_pending(s, proc=None, timeout=20.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            raise AssertionError(f"the filer stopped first: {proc.communicate()}")
        pending = ok(s.p["client"].call("approval.pending", s.person))["pending"]
        if pending:
            return pending[0]["approval"]
        time.sleep(0.1)
    raise AssertionError("no approval request arrived")


def decide(s, aid):
    """The person's device: show the gateway's text, and sign what was shown."""
    record = ok(s.p["client"].call("approval.show", s.person, approval=aid))
    digest = display.digest(record["display"])
    sig = s.person_key.sign(approval_message(aid, "mail.send", record["fingerprint"], digest, True))
    ok(s.p["client"].call("approval.decide", s.person, approval=aid, approve=True,
                          signature=base64.b64encode(sig).decode(), display_sha256=digest))


def approve_pending(s, proc=None):
    aid = wait_pending(s, proc)
    decide(s, aid)
    return aid


def filer(s, run="trip-7", vulnerable=(), wait=20.0, extra=()):
    cmd = [sys.executable, str(FILER), "--identity", str(s.identity_path), "--run", run,
           "--receipt", RECEIPT, "--api", s.api.origin, "--notify", BOSS,
           "--approval-wait", str(wait), *extra]
    if vulnerable:
        cmd += ["--vulnerable", ",".join(vulnerable)]
    return subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def finish(proc, timeout=30.0):
    out, err = proc.communicate(timeout=timeout)
    return proc.returncode, [json.loads(line) for line in out.splitlines() if line.strip()], err


def filings(s):
    return [e for e in s.api.effects() if e["path"] == "/v1/expenses"]


# ---- the SDK itself ----------------------------------------------------------

def test_typed_reads_refusals_and_required_ids(desk):
    with Client.remote(desk.identity) as c:
        assert c.peer == "filer" and "status_by_idem" in c.features
        doc = c.read(RECEIPT)
        assert (doc.version, doc.data) == (1, b"Taxi to the airport, 42.50 EUR")
        with pytest.raises(Denied) as refused:
            c.read("obj-taxes")
        assert refused.value.reason == "out_of_scope"
        with pytest.raises(ValueError, match="operation ID"):
            c.http("POST", desk.api.origin + "/v1/expenses", idem="")
        with pytest.raises(TypeError):
            c.http("POST", desk.api.origin + "/v1/expenses", idem="x", body="not bytes")
    assert desk.api.log == []  # nothing left for the ones refused here


def test_an_effect_is_a_typed_outcome_and_repeats_by_id(desk):
    with Client.remote(desk.identity) as c:
        idem = stable_id("t", "file")
        first = c.http("POST", desk.api.origin + "/v1/expenses", idem=idem, body=b"{}")
        assert first.accepted and first.succeeded and first.response.status == 200
        again = c.http("POST", desk.api.origin + "/v1/expenses", idem=idem, body=b"{}")
        assert again.decision == first.decision
        assert c.outcome_of(idem).status == "accepted"
        assert c.outcome_of(stable_id("t", "never")) is None
        with pytest.raises(Denied, match="replay_mismatch"):  # the same ID for something else
            c.http("POST", desk.api.origin + "/v1/expenses", idem=idem, body=b'{"other": 1}')
    assert len(filings(desk)) == 1


def test_a_lost_reply_names_its_id_and_resumes_without_a_second_effect(desk):
    c = Client.remote(desk.identity)
    c.hello()
    idem = stable_id("t", "lost")
    desk.lab.control("pause.arm", point="send.handed")
    caught = {}

    def go():
        try:
            c.http("POST", desk.api.origin + "/v1/expenses", idem=idem, body=b"{}")
        except Exception as exc:  # noqa: BLE001
            caught["exc"] = exc

    t = threading.Thread(target=go)
    t.start()
    desk.lab.wait_paused()
    c.transport.sock.shutdown(2)  # the connection drops while the effect is handed over
    t.join(10)
    desk.lab.control("resume")
    assert isinstance(caught["exc"], ReplyLost) and caught["exc"].idem == idem
    assert len(filings(desk)) == 1
    deadline = time.monotonic() + 10
    while c.outcome_of(idem).status == "uncertain" and time.monotonic() < deadline:
        time.sleep(0.05)  # the gateway settles once its answer arrives
    again = c.resume("http", method="POST", url=desk.api.origin + "/v1/expenses", idem=idem, body=b"{}")
    assert again.accepted and len(filings(desk)) == 1
    c.close()


@pytest.mark.parametrize("vulns", [(), ("unpinned",)], ids=["real", "unpinned"])
def test_a_wrong_certificate_gets_nothing(make_setup, api, tmp_path, vulns):
    s = build(make_setup, api, tmp_path)
    if not vulns:
        with pytest.raises(CertificateRefused):
            enroll(s.gateway, code=s.invite["code"], fingerprint="00" * 32)
        # The code was never sent: it still works.
        assert enroll(s.gateway, code=s.invite["code"], fingerprint=s.invite["certificate_sha256"]).peer == "filer"
    else:
        # The control sends the code to whatever answered: here the real gateway, but it
        # could have been anyone holding another certificate.
        assert enroll(s.gateway, code=s.invite["code"], fingerprint="00" * 32, vulnerabilities=vulns).peer == "filer"


@pytest.mark.parametrize("vulns", [(), ("unchecked_features",)], ids=["real", "unchecked_features"])
def test_an_unadvertised_feature_is_refused_locally(make_setup, api, tmp_path, vulns):
    s = build(make_setup, api, tmp_path, advertise="none")
    identity = enroll(s.gateway, code=s.invite["code"], fingerprint=s.invite["certificate_sha256"])
    with Client.remote(identity, vulnerabilities=vulns) as c:
        if vulns:  # sent anyway; this gateway happens to answer it
            with pytest.raises(Denied, match="unknown_decision"):
                c.status(idem="nothing-yet")
        else:
            with pytest.raises(Unsupported):
                c.status(idem="nothing-yet")


def test_the_lab_remote_client_and_the_sdk_sign_alike(desk):
    """The lab's attack client now signs with the SDK's message; the gateway accepts both."""
    from harness.remote_client import RemoteClient
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key = Ed25519PrivateKey.from_private_bytes(desk.identity.key)
    rc = RemoteClient(desk.lab.remote_port, "filer", key, tls_ca=desk.lab.tls_ca)
    try:
        assert rc.call("hello")["result"]["peer"] == "filer"
    finally:
        rc.close()


# ---- the second client: the expense filer ---------------------------------------

def test_the_filer_files_once_and_mails_once(desk):
    proc = filer(desk)
    approve_pending(desk, proc)
    code, steps, err = finish(proc)
    assert code == 0, (steps, err)
    assert [st["step"] for st in steps] == ["read", "derived", "filed", "approval", "mailed"]
    [filing] = filings(desk)
    assert json.loads(filing["body"]) == {"receipt": RECEIPT, "version": 1, "amount": "42.50 EUR"}
    assert filing["headers"]["authorization"] == TOKEN  # added by the gateway, never by the agent
    assert [m["recipients"] for m in desk.obs.mail()] == [[BOSS]]
    # Filing used the narrower handle the filer derived for itself.
    tree = ok(desk.p["service"].call("handle.tree", desk.agent))
    mine = [g for g in tree["grants"] if g["holder"] == "filer"]
    assert len(mine) == 2 and any(g["ops"] == ["http"] for g in mine)


@pytest.mark.parametrize("vulns", [(), ("random_ids",)], ids=["real", "random_ids"])
def test_a_filer_killed_mid_filing_files_once_on_rerun(desk, vulns):
    desk.lab.control("pause.arm", point="send.handed")
    proc = filer(desk, vulnerable=vulns)
    desk.lab.wait_paused()  # the filing is handed to the API; its reply hasn't gone back
    proc.send_signal(signal.SIGKILL)
    proc.wait(10)
    desk.lab.control("resume")
    rerun = filer(desk, vulnerable=vulns)
    approve_pending(desk, rerun)
    code, steps, err = finish(rerun)
    assert code == 0, (steps, err)
    assert len(filings(desk)) == (2 if vulns else 1)
    assert len(desk.obs.mail()) == 1


def test_a_filer_killed_mid_mail_mails_once_on_rerun(desk):
    proc = filer(desk)
    aid = wait_pending(desk, proc)
    desk.lab.control("pause.arm", point="send.handed")  # the next send is the approved mail
    decide(desk, aid)
    desk.lab.wait_paused()
    proc.send_signal(signal.SIGKILL)
    proc.wait(10)
    desk.lab.control("resume")
    # Run it again from the start: every step repeats by ID; the used approval and the
    # handed-over mail come back as they were, and nothing happens twice.
    code, steps, err = finish(filer(desk))
    assert code == 0, (steps, err)
    assert [st["status"] for st in steps if st["step"] in ("approval", "mailed")] == ["used", "accepted"]
    assert len(filings(desk)) == 1 and len(desk.obs.mail()) == 1
    # And once more, after it finished: still once.
    code, steps, err = finish(filer(desk))
    assert code == 0 and len(filings(desk)) == 1 and len(desk.obs.mail()) == 1


@pytest.mark.parametrize("vulns", [(), ("accepted_is_success",)], ids=["real", "accepted_is_success"])
def test_a_refused_filing_is_not_success(desk, vulns):
    answer = desk.api._answer
    desk.api._answer = lambda method, path, entry: (
        (422, {"Content-Type": "application/json"}, b'{"error": "duplicate receipt"}')
        if path == "/v1/expenses" else answer(method, path, entry))
    code, steps, _ = finish(filer(desk, vulnerable=vulns, wait=0.5))
    filed = next(st for st in steps if st["step"] == "filed")
    assert (filed["status"], filed["service"]) == ("accepted", "refused")
    if vulns:  # the control treats a delivered refusal as filed and asks to mail about it
        assert any(st["step"] == "approval" for st in steps)
    else:
        assert code == 4 and not any(st["step"] == "approval" for st in steps)
        assert ok(desk.p["client"].call("approval.pending", desk.person))["pending"] == []


def test_stripe_mode_files_an_invoice_item_with_a_gateway_key(desk):
    """The request Stripe would get: form-encoded, cents, the customer, and the gateway's own key."""
    answer = desk.api._answer
    desk.api._answer = lambda method, path, entry: (
        (200, {"Content-Type": "application/json"}, b'{"id": "ii_test_1", "object": "invoiceitem"}')
        if path == "/v1/invoiceitems" else answer(method, path, entry))
    proc = filer(desk, extra=("--stripe-customer", "cus_test_42"))
    approve_pending(desk, proc)
    code, steps, err = finish(proc)
    assert code == 0, (steps, err)
    filed = next(st for st in steps if st["step"] == "filed")
    assert (filed["service"], filed["id"]) == ("succeeded", "ii_test_1")
    [request] = [e for e in desk.api.effects() if e["path"] == "/v1/invoiceitems"]
    from urllib.parse import parse_qs
    assert parse_qs(request["body"].decode()) == {
        "customer": ["cus_test_42"], "amount": ["4250"], "currency": ["eur"],
        "description": [f"Expense: {RECEIPT} (version 1)"]}
    assert request["headers"]["content-type"] == "application/x-www-form-urlencoded"
    assert request["headers"]["authorization"] == TOKEN
    assert request["idem"].startswith("purser-") and request["idem"].endswith(filed["decision"])


def test_a_recipient_inside_the_grant_needs_no_approval(desk):
    cmd = [sys.executable, str(FILER), "--identity", str(desk.identity_path), "--run", "inside",
           "--receipt", RECEIPT, "--api", desk.api.origin, "--notify", ACCT, "--approval-wait", "1"]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    steps = [json.loads(line) for line in out.stdout.splitlines() if line.strip()]
    assert out.returncode == 0, (steps, out.stderr)
    assert [st["step"] for st in steps] == ["read", "derived", "filed", "mailed"]
    assert ok(desk.p["client"].call("approval.pending", desk.person))["pending"] == []
    assert [m["recipients"] for m in desk.obs.mail()] == [[ACCT]]
