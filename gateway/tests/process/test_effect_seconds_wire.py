"""Across processes: hello says how long effects may take, and the sandboxed mail
adapter renders from the configured sender, so it works with a real mail server."""

import json
import os
from email import policy
from email.parser import BytesParser

import pytest

from harness.lab import make_certificate
from harness.smtp_service import SmtpService
from lab_setup import ok, reason

SENDER = TO = "me@mydomain.test"


@pytest.fixture
def mail_server(tmp_path):
    cert, key = make_certificate(tmp_path, "smtp")
    server = SmtpService(str(cert), str(key))
    cfg = tmp_path / "mail.json"
    cfg.write_text(json.dumps({"host": "127.0.0.1", "port": server.port,
                               "username": server.username, "password": server.password,
                               "from": SENDER, "ca_file": str(cert)}))
    os.chmod(cfg, 0o600)
    server.config = cfg
    yield server
    server.close()


def test_hello_says_how_long_each_effect_may_take(make_setup):
    s = make_setup(http_timeout=0.5)  # the lab receiver acknowledges within 0.5 s
    assert ok(s.p["worker"].call("hello"))["effect_seconds"] == {
        "http.send": 1.0, "mail.send": 0.5, "dispatch.send": 0.5}


def test_with_a_mail_server_mail_gets_two_of_its_timeouts(make_setup, mail_server):
    s = make_setup(http_timeout=0.5, smtp_config=mail_server.config)
    assert ok(s.p["worker"].call("hello"))["effect_seconds"] == {"http.send": 1.0, "mail.send": 60.0}


def test_an_older_gateway_profile_omits_it(make_setup):
    reply = ok(make_setup(advertise="none").p["worker"].call("hello"))
    assert "effect_seconds" not in reply and reply["features"] == []


@pytest.mark.parametrize("vulns, mode, delivered", [
    ((), "honest", True),
    (("adapter_lab_sender",), "honest", False),  # the broker hands the adapter the lab sender
    ((), "lab_sender", False),                   # an adapter that ignores what it was given
], ids=["real", "adapter_lab_sender", "adapter_ignores_sender"])
def test_the_mail_adapter_renders_from_the_configured_sender(make_setup, mail_server, vulns, mode,
                                                             delivered):
    s = make_setup(vulns, smtp_config=mail_server.config)
    s.lab.attach_adapter("mail", mode=mode)
    task = s.lab.issue_root("worker", ops={"send"}, recipients={TO}, expires_in=600,
                            pools={"policy:mail": 1})
    r = s.p["worker"].call("mail.send", task, to=[TO], subject="Hello", body="Hi.", idem="m-1")
    if delivered:
        assert ok(r)["status"] == "accepted"
        [m] = mail_server.messages
        msg = BytesParser(policy=policy.default).parsebytes(m["raw"])
        assert msg["From"] == SENDER and msg["Message-ID"].endswith("@mydomain.test>")
    else:  # read back, found wrong, cancelled before anything reached the server
        assert reason(r) == "compose_mismatch" and mail_server.messages == []
