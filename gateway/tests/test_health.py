"""Health checks reach a tool without performing an effect (D28, phase 3)."""

import json
import os
from types import SimpleNamespace

import pytest

from harness.imap_service import ImapService
from harness.lab import make_certificate
from harness.smtp_service import SmtpService
from purser import health
from purser.smtp import load_config

SENDER = "me@mydomain.test"


@pytest.fixture
def lab(tmp_path):
    cert, key = make_certificate(tmp_path, "mail")
    smtp = SmtpService(str(cert), str(key))
    imap = ImapService(smtp, str(cert), str(key), owner=SENDER)
    path = tmp_path / "mail.json"
    path.write_text(json.dumps({"host": "127.0.0.1", "port": smtp.port, "username": smtp.username,
                                "password": smtp.password, "from": SENDER, "ca_file": str(cert),
                                "imap_host": "127.0.0.1", "imap_port": imap.port}))
    os.chmod(path, 0o600)
    yield SimpleNamespace(smtp=smtp, imap=imap, cfg=load_config(path))
    imap.close()
    smtp.close()


def test_mail_tools_are_reached_and_nothing_is_sent(lab):
    results = health.check_all(lab.cfg, [])
    assert results["mail server"]["ok"] and results["mailbox (IMAP)"]["ok"], results
    assert lab.smtp.messages == []  # logged in, never MAIL
    assert lab.imap.opened == ["EXAMINE"]  # read-only


def test_a_wrong_password_shows_as_unhealthy(lab):
    lab.smtp.password = "changed-since"
    results = health.check_all(lab.cfg, [])
    assert not results["mail server"]["ok"] and not results["mailbox (IMAP)"]["ok"]


def test_a_wrong_certificate_shows_as_unhealthy(lab, tmp_path):
    (tmp_path / "other").mkdir()
    other, _ = make_certificate(tmp_path / "other", "other")
    cfg = {**lab.cfg, "ca_file": str(other)}
    results = health.check_all(cfg, [])
    assert not results["mail server"]["ok"] and not results["mailbox (IMAP)"]["ok"]
    assert lab.imap.logins == 0  # no password went to a server it couldn't verify
