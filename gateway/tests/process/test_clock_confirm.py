"""After a reboot, `purser-admin clock confirm` lets paused work go on (D7).

A reboot is a saved clock from another boot: the service is stopped, the boot ID in its
database is changed, and it starts again. What the pause stops is asked of a real agent.
"""

import base64
import json
import os
import signal
import sqlite3
import subprocess
import time
from pathlib import Path

import pytest

from test_service import GATEWAY, Client, enroll, purser_command, service  # noqa: F401
from test_setup_service import machine, questions, sign_in  # noqa: F401

from purser_client import Unavailable  # noqa: E402  (test_service puts the SDK on the path)


def reboot(state, off_for=0.0):
    """As if the machine had restarted, `off_for` seconds after the clock was last saved."""
    db = sqlite3.connect(state / "broker.db")
    saved = json.loads(db.execute("SELECT value FROM meta WHERE key = 'clock'").fetchone()[0])
    saved.update(boot_id="the-boot-before", wall=saved["wall"] - off_for)
    db.execute("UPDATE meta SET value = ? WHERE key = 'clock'", (json.dumps(saved),))
    db.commit()
    db.close()


def says(directory, answer):
    """A `timedatectl` first on PATH that gives this answer about network time."""
    directory.mkdir(exist_ok=True)
    tool = directory / "timedatectl"
    new = directory / "new"
    new.write_text(f"#!/bin/sh\n{answer}\n")
    new.chmod(0o755)
    new.rename(tool)


def eventually(what, seconds=10):
    deadline = time.monotonic() + seconds
    while not what():
        assert time.monotonic() < deadline
        time.sleep(0.05)


def confirm(state, answer, vulns=()):
    return subprocess.run([*purser_command("purser.admin", vulns), "--state", str(state), "clock", "confirm"],
                          cwd=GATEWAY, input=answer, capture_output=True, text=True, timeout=30)


def certain(s):
    return s.ok("status")["clock"]["certain"]


@pytest.fixture
def paused(service, tmp_path, monkeypatch):  # noqa: F811
    """A service with a working agent, after a reboot, on a machine whose time isn't synchronized."""
    says(tmp_path / "bin", "echo no")
    monkeypatch.setenv("PATH", f"{tmp_path / 'bin'}:{os.environ['PATH']}")
    s = service()
    s.ok("store.create", object="note", data=base64.b64encode(b"hello").decode())
    s.root = s.ok("root.issue", holder="matt", ops=["read", "derive"], objects=["note"], expires_in=3600)["grant"]
    inv = s.ok("root.invite", grant=s.root, name="helper", ops=["read"], objects=["note"], expires_in=1800)
    s.agent = enroll(s.gateway, code=inv["code"], fingerprint=inv["certificate_sha256"])
    s.stop()
    reboot(s.state)
    s.start()
    return s


def read(s):
    s.agent.address = s.gateway
    with Client.remote(s.agent) as agent:
        return agent.read("note").data


def grant(s):
    return next(g["status"] for g in s.ok("view.grants")["grants"] if g["grant"] == s.root)


def test_a_yes_lets_the_grant_work_again_and_is_journaled(paused):
    assert grant(paused) == "clock_uncertain"
    with pytest.raises(Unavailable, match="clock_uncertain"):
        read(paused)
    item = next(i for i in paused.ok("check")["checks"] if i["check"] == "clock")
    assert item["status"] == "warn" and "purser-admin clock confirm" in item["detail"]
    r = confirm(paused.state, "yes\n")
    assert r.returncode == 0 and "It says it is now" in r.stdout, r.stderr
    assert certain(paused) and grant(paused) == "active"
    assert read(paused) == b"hello"
    assert [e["action"] for e in paused.journal() if e["kind"] == "operator"][-1] == "clock.confirm"
    again = confirm(paused.state, "")
    assert again.returncode == 0 and "nothing to confirm" in again.stdout
    paused.stop()
    paused.start()  # a plain restart, on the same boot, asks nothing again
    assert certain(paused)


@pytest.mark.parametrize("answer", ["no\n", "\n", "", "maybe\n"])
def test_anything_but_yes_confirms_nothing(paused, answer):
    r = confirm(paused.state, answer)
    assert r.returncode == 1 and "timedatectl" in r.stderr and "Traceback" not in r.stderr
    assert not certain(paused) and grant(paused) == "clock_uncertain"


def test_vulnerable_command_confirms_without_a_yes(paused):
    confirm(paused.state, "no\n", ["clock_confirmed_without_yes"])
    assert certain(paused)


def test_time_off_still_ends_a_grant(paused):
    paused.stop()
    reboot(paused.state, off_for=7200)
    paused.start()
    assert confirm(paused.state, "yes\n").returncode == 0
    assert grant(paused) == "expired"


def test_the_socket_can_only_confirm(paused):
    assert paused.op("clock.certain", certain=True)["error"]["reason"] == "test_only"
    assert paused.ok("clock.confirm", certain=False) == {"confirmed": True, "certain": True}
    assert certain(paused)


# ---- network time ----

def test_it_goes_on_by_itself_once_network_time_agrees(paused, tmp_path):
    time.sleep(3)  # looked at least twice, and network time didn't agree
    assert not certain(paused) and grant(paused) == "clock_uncertain"
    says(tmp_path / "bin", "echo yes")
    eventually(lambda: certain(paused))
    assert read(paused) == b"hello"
    [entry] = [e for e in paused.journal() if e["kind"] == "clock_confirmed"]
    assert entry["by"] == "network time"


def test_time_off_counts_when_network_time_confirms_it(paused, tmp_path):
    paused.stop()
    reboot(paused.state, off_for=7200)
    says(tmp_path / "bin", "echo yes")
    paused.start()
    eventually(lambda: certain(paused))
    assert grant(paused) == "expired"


@pytest.mark.parametrize("answer", ["echo no", "echo", "echo yes; exit 1", "exit 1", "echo yes, probably"])
def test_anything_but_a_plain_yes_is_a_no(tmp_path, monkeypatch, answer):
    from purser.clock import network_time
    says(tmp_path / "bin", answer)
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))
    assert not network_time()
    says(tmp_path / "bin", "echo yes")
    assert network_time()
    (tmp_path / "bin" / "timedatectl").unlink()
    assert not network_time()


def test_vulnerable_service_goes_on_without_network_time(paused):
    paused.stop()
    paused.vulns = ["clock_ignores_network"]
    paused.start()
    eventually(lambda: certain(paused))


# ---- setup, when the machine restarts after Purser first ran ----

def restarted(machine):  # noqa: F811
    """Setup reached the phone, then the machine restarted."""
    says(Path(machine.env["PATH"].split(":")[0]), "echo no")
    machine.finished()
    run = machine.setup()
    questions(run)
    run.until("Waiting for the passkey")
    run.proc.send_signal(signal.SIGINT)
    run.end()
    pid = machine.dir / "service.pid"
    os.kill(int(pid.read_text()), signal.SIGTERM)
    deadline = time.monotonic() + 20
    while (machine.state / "operator.sock").exists():
        assert time.monotonic() < deadline
        time.sleep(0.05)
    pid.unlink()
    reboot(machine.state)


def test_setup_asks_about_the_time_and_goes_on(machine):  # noqa: F811
    restarted(machine)
    run = machine.setup()
    run.answer("Is that right?", "yes")
    sign_in(machine, run)
    assert machine.op("status")["clock"]["certain"]


def test_setup_asks_nothing_when_network_time_agrees(machine):  # noqa: F811
    restarted(machine)
    says(Path(machine.env["PATH"].split(":")[0]), "sleep 1; echo yes")  # setup gives it a moment
    run = machine.setup()
    assert "Is that right?" not in run.until("Waiting for the passkey")
    assert machine.op("status")["clock"]["certain"]


@pytest.mark.parametrize("vulns", [(), ("clock_confirmed_without_yes",)])
def test_setup_stops_when_the_time_is_wrong(machine, vulns):  # noqa: F811
    restarted(machine)
    run = machine.setup(*vulns)
    run.answer("Is that right?", "no")
    if vulns:
        run.until("Waiting for the passkey")
        assert machine.op("status")["clock"]["certain"]
        return
    code, text = run.end()
    assert code == 1 and "timedatectl" in text and "keeps your answers" in text
    assert not machine.op("status")["clock"]["certain"]
