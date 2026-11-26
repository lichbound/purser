"""Snapshot and restore of a running service (D35-C3, step 57), across real processes.

`purser-admin snapshot` asks the running service; `purser-admin restore` runs on
its own with the service stopped; the service then starts on the restored state.
Agents speak over the wire with their own keys. Outcomes are read from the state
directory, the kept-aside state and the agents' own refusals.
"""

import base64
import json
import sqlite3
import subprocess
import sys

import pytest

from test_service import GATEWAY, Running
from purser_client import Client, Denied, enroll  # after test_service, which puts the SDK on the path


@pytest.fixture
def service(tmp_path):
    running = []

    def start(vulns=()):
        r = Running(tmp_path / "service", vulns).start()
        running.append(r)
        return r

    yield start
    for r in running:
        r.stop()


def admin(state, *args):
    return subprocess.run([sys.executable, "-m", "purser.admin", "--state", str(state), *args],
                          cwd=GATEWAY, capture_output=True, text=True, timeout=60)


def agent(s, root, name):
    inv = s.ok("root.invite", grant=root, name=name, ops=["read"], objects=["obj-notes"], expires_in=1800)
    return enroll(s.gateway, code=inv["code"], fingerprint=inv["certificate_sha256"])


def test_snapshot_then_restore_ends_old_authority_and_keeps_later_revocations(service, tmp_path):
    s = service()
    s.ok("store.create", object="obj-notes", data=base64.b64encode(b"week 42 notes").decode())
    root = s.ok("root.issue", holder="matt", ops=["read", "derive"], objects=["obj-notes"],
                expires_in=3600)["grant"]
    kept, cut = agent(s, root, "kept"), agent(s, root, "cut")
    pin = s.ok("status")["certificate_sha256"]
    taken = admin(s.state, "snapshot", str(tmp_path / "snap"))
    assert taken.returncode == 0, taken.stderr
    snap = json.loads(taken.stdout)
    assert snap["locker"] == "file" and snap["schema"] >= 13
    assert any(e["kind"] == "operator" and e.get("action") == "snapshot" for e in s.journal())
    # After the snapshot: an agent's session is cut off, and a document added.
    s.ok("session.revoke", peer="cut")
    s.ok("store.create", object="obj-later", data=base64.b64encode(b"later").decode())
    running = admin(s.state, "restore", str(tmp_path / "snap"))
    assert running.returncode == 1 and "service_running" in running.stderr
    s.stop()
    done = admin(s.state, "restore", str(tmp_path / "snap"), "--json")
    assert done.returncode == 0, done.stderr
    result = json.loads(done.stdout)
    assert result["epoch"] == 1 and result["ended"]["grants"] == 3 and result["ended"]["sessions"] == 1
    # The state it replaced, whole, beside it.
    aside = tmp_path / result["aside"].rsplit("/", 1)[1]
    with sqlite3.connect(aside / "broker.db") as db:
        assert db.execute("SELECT COUNT(*) FROM grants WHERE revoked=0").fetchone() == (3,)
    s = service()
    assert s.ok("status")["certificate_sha256"] == pin  # agents' pins still hold
    kept.address = s.gateway
    with Client.remote(kept) as client:
        with pytest.raises(Denied, match="restored"):
            client.read("obj-notes")
        assert client.call("hello")["peer"] == "kept"  # still known: it can ask again
    cut.address = s.gateway
    with pytest.raises(Exception):
        with Client.remote(cut) as client:
            client.call("hello")
    with sqlite3.connect(s.state / "broker.db") as db:
        assert db.execute("SELECT peer FROM sessions ORDER BY peer").fetchall() == [("kept",)]
        assert db.execute("SELECT COUNT(*) FROM grants WHERE revoked=0").fetchone() == (0,)
    assert not (s.state / "store/objects/obj-later").exists()
    [entry] = [e for e in s.journal() if e["kind"] == "restored"]
    assert entry["manifest_sha256"] == snap["manifest_sha256"] and entry["previous_lost"] is False


def test_a_tampered_snapshot_changes_nothing(service, tmp_path):
    s = service()
    assert admin(s.state, "snapshot", str(tmp_path / "snap")).returncode == 0
    s.stop()
    (tmp_path / "snap/service.json").write_text('{"locker": "file", "remote_host": "0.0.0.0"}')
    before = (s.state / "broker.db").read_bytes()
    r = admin(s.state, "restore", str(tmp_path / "snap"))
    assert r.returncode == 1 and "changed" in r.stderr
    assert (s.state / "broker.db").read_bytes() == before
    assert not list(tmp_path.glob("service.before-restore-*"))


def test_snapshot_needs_a_new_directory_outside_the_state(service, tmp_path):
    s = service()
    (tmp_path / "taken").mkdir()
    r = admin(s.state, "snapshot", str(tmp_path / "taken"))
    assert r.returncode == 1 and "exists" in r.stderr
    r = admin(s.state, "snapshot", str(s.state / "inner"))
    assert r.returncode == 1 and "inside_state" in r.stderr


def test_without_the_replaced_state_the_portal_asks_each_person_to_check_devices(tmp_path):
    from harness.portal_lab import Browser
    from test_first_person import first_device
    from test_phone_enrollment import Home, phone
    home = Home(tmp_path)
    try:
        s = home.start()
        tab, p, _ = first_device(home, s)
        assert "restore" not in tab.get("/api/me").json()
        assert admin(s.state, "snapshot", str(tmp_path / "snap")).returncode == 0
        s.stop()
        (s.state / "broker.db").write_bytes(b"lost")
        assert admin(s.state, "restore", str(tmp_path / "snap")).returncode == 1  # not without saying so
        r = admin(s.state, "restore", str(tmp_path / "snap"), "--previous-lost")
        assert r.returncode == 0, r.stderr
        assert "remove any device they had removed since" in r.stdout
        s = home.start()
        tab = Browser(s.portal.port, home.cafile)
        assert tab.sign_in(p).status == 200
        notice = tab.get("/api/me").json()["restore"]
        assert notice == {"snapshot_utc": json.loads((tmp_path / "snap/manifest.json").read_text())["created_utc"]}
    finally:
        home.stop()
