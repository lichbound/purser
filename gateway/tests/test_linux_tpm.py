"""The linux-tpm Locker backend: the data key sealed through `systemd-creds` (D35-C5, step 59).

WSL has no TPM, so a stand-in `systemd-creds` (harness/fake_systemd_creds.py)
simulates one per machine. The real tool is exercised on a machine with a TPM
(the Hyper-V VM); these tests fix what Purser asks of it and what it refuses.
"""
import json
import os
import secrets
import sqlite3
import stat
import sys
from pathlib import Path

import pytest

from purser import migrations
from purser.locker import FileBackend, LinuxTpmBackend, Locked, Locker

FAKE = Path(__file__).resolve().parents[1] / "harness" / "fake_systemd_creds.py"


class Machine:
    """One simulated TPM, and a `systemd-creds` on it."""

    def __init__(self, tmp, name="m1", tpm=True):
        self.dir = tmp / name
        self.dir.mkdir()
        if tpm:
            (self.dir / "tpm").write_bytes(secrets.token_bytes(32))
        self.tool = self.dir / "systemd-creds"
        self.tool.write_text(f"#!/bin/sh\nFAKE_TPM_DIR={self.dir} exec {sys.executable} {FAKE} \"$@\"\n")
        self.tool.chmod(self.tool.stat().st_mode | stat.S_IXUSR)

    def backend(self, vulns=()):
        return LinuxTpmBackend(tool=str(self.tool), vulns=vulns)

    def calls(self):
        return [json.loads(line) for line in (self.dir / "calls").read_text().splitlines()]


def database(tmp, name="broker.db"):
    db = sqlite3.connect(tmp / name, isolation_level=None)
    migrations.migrate(db, tmp / name, locker_backend=FileBackend(tmp))  # tables only; no credential yet
    db.execute("DELETE FROM locker_key")
    return db


@pytest.fixture
def m(tmp_path):
    return Machine(tmp_path)


def test_the_data_key_is_sealed_by_the_tpm_and_opens_again(tmp_path, m):
    db = database(tmp_path)
    first = Locker(db, m.backend())
    assert first.status() == {"backend": "linux-tpm", "available": True, "reason": None}
    first.rotate("http:https://api.example", "s3cret")
    again = Locker(db, m.backend())
    assert again.key == first.key and again.read("http:https://api.example") == "s3cret"
    kind, wrapped = db.execute("SELECT backend, wrapped FROM locker_key").fetchone()
    assert kind == "linux-tpm" and first.key not in wrapped


def test_it_asks_for_the_tpm_with_no_pcrs_and_its_own_name(m, tmp_path):
    Locker(database(tmp_path), m.backend())
    encrypt, = [c for c in m.calls() if c[0] == "encrypt"]
    assert encrypt == ["encrypt", "--with-key=tpm2", "--tpm2-pcrs=", "--name=purser-locker-data-key", "-", "-"]
    Locker(sqlite3.connect(tmp_path / "broker.db", isolation_level=None), m.backend())
    assert m.calls()[-1] == ["decrypt", "--name=purser-locker-data-key", "-", "-"]


@pytest.mark.parametrize("vulns", [(), ("linux_tpm_any_key",)], ids=["real", "linux_tpm_any_key"])
def test_without_a_tpm_there_is_no_locker_never_a_weaker_key(tmp_path, vulns):
    m = Machine(tmp_path, tpm=False)
    db = database(tmp_path)
    locker = Locker(db, m.backend(vulns))
    if vulns:
        assert locker.status()["available"]  # quietly sealed with the host key
        assert json.loads(db.execute("SELECT wrapped FROM locker_key").fetchone()[0])["h"]["key"] == "host"
    else:
        assert locker.status() == {"backend": "linux-tpm", "available": False, "reason": "locker_locked"}
        assert db.execute("SELECT COUNT(*) FROM locker_key").fetchone() == (0,)


@pytest.mark.parametrize("vulns", [(), ("linux_tpm_unnamed",)], ids=["real", "linux_tpm_unnamed"])
def test_a_credential_sealed_for_something_else_is_refused(tmp_path, m, vulns):
    db = database(tmp_path)
    import subprocess
    other = subprocess.run([str(m.tool), "encrypt", "--with-key=tpm2", "--tpm2-pcrs=", "--name=something-else",
                            "-", "-"], input=os.urandom(32), capture_output=True, check=True).stdout
    db.execute("INSERT INTO locker_key VALUES (1, 'linux-tpm', ?)", (other,))
    assert Locker(db, m.backend(vulns)).status()["available"] == bool(vulns)


def test_another_machines_tpm_cannot_open_it(tmp_path, m):
    db = database(tmp_path)
    Locker(db, m.backend())
    elsewhere = Machine(tmp_path, "m2")
    assert Locker(db, elsewhere.backend()).status()["available"] is False


def test_a_locker_made_by_another_backend_stays_locked(tmp_path, m):
    """The backend is chosen once (D35-C5(3)); moving between them is rewrapping, W04."""
    db = database(tmp_path)
    Locker(db, FileBackend(tmp_path))
    assert Locker(db, m.backend()).status()["available"] is False


def test_the_tools_own_messages_never_become_the_reason(tmp_path, m):
    db = database(tmp_path)
    db.execute("INSERT INTO locker_key VALUES (1, 'linux-tpm', ?)", (b"secret-looking bytes",))
    locker = Locker(db, m.backend())
    assert locker.status()["reason"] == "locker_locked"
    with pytest.raises(Locked) as e:
        m.backend().unwrap(b"secret-looking bytes")
    assert "secret" not in str(e.value) and e.value.reason == "locker_locked"


def test_a_missing_tool_is_a_locked_locker(tmp_path):
    db = database(tmp_path)
    assert Locker(db, LinuxTpmBackend(tool=str(tmp_path / "nowhere"))).status()["available"] is False


def test_the_service_takes_linux_tpm_from_its_settings(tmp_path):
    import argparse
    from purser.service import load_settings
    (tmp_path / "service.json").write_text(json.dumps({"locker": "linux-tpm"}))
    assert load_settings(tmp_path, argparse.Namespace())["locker"] == "linux-tpm"
    (tmp_path / "service.json").write_text(json.dumps({"locker": "systemd"}))
    with pytest.raises(ValueError, match="linux-tpm"):
        load_settings(tmp_path, argparse.Namespace())


def test_a_linux_tpm_snapshot_may_restore_to_another_path_and_holds_no_key_file(tmp_path):
    """Bound to the machine's TPM, not to the state path (D35-C5(4))."""
    from purser.snapshot import restore, take, verify
    from test_snapshot import Gateway
    g = Gateway(tmp_path)
    take(g.state, g.b.db, g.b.lock, tmp_path / "snap", clock=g.b.clock, locker="linux-tpm")
    assert "locker.kek" not in verify(tmp_path / "snap")["files"]
    g.stop()
    moved = tmp_path / "moved"
    assert restore(moved, tmp_path / "snap", previous_lost=True)["restored"] == str(moved)


def test_a_failing_tool_is_refused_whatever_it_printed(tmp_path):
    tool = tmp_path / "systemd-creds"
    tool.write_text("#!/bin/sh\ncat\nexit 1\n")  # echoes its input, then fails
    tool.chmod(0o755)
    with pytest.raises(Locked):
        LinuxTpmBackend(tool=str(tool)).unwrap(b"sealed")
    with pytest.raises(Locked):
        LinuxTpmBackend(tool=str(tmp_path / "nowhere")).wrap(b"key")


def test_check_counts_linux_tpm_as_a_real_backend(tmp_path):
    from purser.check import _config_items
    tmp_path.chmod(0o700)
    item = {i["check"]: i for i in _config_items(tmp_path, {"locker": "linux-tpm", "root_request_caps": None,
                                                            "portal": None})}["locker backend"]
    assert item == {"check": "locker backend", "status": "ok", "detail": "linux-tpm"}


def test_a_linux_tpm_snapshot_with_a_key_file_is_refused(tmp_path):
    from purser.snapshot import SnapshotError, take, verify
    from test_snapshot import Gateway
    g = Gateway(tmp_path)
    take(g.state, g.b.db, g.b.lock, tmp_path / "snap", clock=g.b.clock, locker="linux-tpm")
    snap = tmp_path / "snap"
    (snap / "locker.kek").write_bytes(b"k" * 32)
    manifest = json.loads((snap / "manifest.json").read_text())
    import hashlib
    manifest["files"]["locker.kek"] = hashlib.sha256(b"k" * 32).hexdigest()
    (snap / "manifest.json").write_text(json.dumps(manifest))
    with pytest.raises(SnapshotError, match="holds no key file"):
        verify(snap)
