"""Real-mail delivery across processes: a confined agent mails through the gateway process,
which submits to a mail server (here a local one) from the configured sender."""

import json
import os
from email import policy
from email.parser import BytesParser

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
