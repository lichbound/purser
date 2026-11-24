"""The person's portal (D33, step 47) inside a running service.

The service is started as a user runs it, with a `portal` entry in
service.json and a lab certificate. Outcomes are checked from outside: the
HTTPS answers a browser gets, and the journal in the state database.

Until step 48 a person can't enroll a portal passkey in a running service,
so the positive sign-in here runs on the `portal_any_origin` switch with the
person's paired helper passkey; the model tests (tests/test_portal.py) sign
in with a real portal passkey over the same HTTPS code.
"""

import json
import sqlite3
import subprocess
import sys

import pytest

from harness.portal_lab import ORIGIN, Browser, make_cert
from test_root_requests_service import configured, pair
from test_service import GATEWAY, Running


def with_portal(state, **portal):
    configured(state)
    cert, key = make_cert(state.parent / "portal-tls")
    values = json.loads((state / "service.json").read_text())
    values["portal"] = {"origin": ORIGIN, "cert": str(cert), "key": str(key),
                        "listen": "127.0.0.1", "port": 0, **portal}
    (state / "service.json").write_text(json.dumps(values))
    return cert


def portal_entries(s):
    with sqlite3.connect(s.state / "broker.db") as db:
        return [e for (body,) in db.execute("SELECT body FROM journal ORDER BY seq")
                if (e := json.loads(body))["kind"] == "portal"]


@pytest.fixture
def started(tmp_path):
    running = []

    def start(vulns=()):
        state = tmp_path / "service"
        cert = with_portal(state) if not running else None
        s = Running(state, vulns).start()
        s.cafile = cert or running[0].cafile
        running.append(s)
        return s
    yield start
    for s in running:
        s.stop()


def browser(s):
    return Browser(s.ok("status")["portal"]["port"], s.cafile)


def test_the_service_serves_its_portal(started):
    s = started()
    status = s.ok("status")["portal"]
    assert status["origin"] == ORIGIN and status["port"] > 0 and status["sessions"] == 0
    assert f"purser service: portal {ORIGIN}" in s.startup_output
    tab = browser(s)
    page = tab.get("/")
    assert page.status == 200 and "frame-ancestors 'none'" in page.headers["Content-Security-Policy"]
    assert tab.get("/api/grants").status == 401
    assert tab.get("/", host="attacker.example").status == 403


@pytest.mark.parametrize("vulns", [(), ("portal_any_origin",)], ids=["real", "portal_any_origin"])
def test_a_paired_helpers_passkey_doesnt_sign_in(started, vulns):
    s = started(vulns)
    device, passkey = pair(s)
    tab = browser(s)
    r = tab.sign_in(passkey)
    if not vulns:
        assert r.status == 401 and portal_entries(s) == []
        return
    assert r.status == 200
    [entry] = portal_entries(s)
    assert entry["peer"] == "matt" and entry["event"] == "signin"
    assert tab.get("/api/me").json()["person"] == "matt"
    assert s.ok("status")["portal"]["sessions"] == 1


def test_a_restart_ends_every_session(started):
    s = started(("portal_any_origin",))
    _, passkey = pair(s)
    tab = browser(s)
    assert tab.sign_in(passkey).status == 200
    s.stop()
    s2 = started(("portal_any_origin",))
    tab.port = s2.ok("status")["portal"]["port"]
    assert tab.get("/api/me").status == 401


@pytest.mark.parametrize("origin", ["http://portal.test:8755", "https://127.0.0.1:8755"])
def test_a_bad_portal_config_refuses_to_start(tmp_path, origin):
    state = tmp_path / "service"
    with_portal(state, origin=origin)
    proc = subprocess.run([sys.executable, "-m", "purser.service", "--state", str(state),
                           "--remote-host", "127.0.0.1", "--remote-port", "0"],
                          cwd=GATEWAY, capture_output=True, text=True, timeout=30)
    assert proc.returncode != 0 and "portal origin" in proc.stderr
