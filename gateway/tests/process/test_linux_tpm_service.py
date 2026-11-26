"""A service on the linux-tpm Locker (D35-C5, step 59), with a stand-in `systemd-creds` on PATH.

The service seals its data key at first start, keeps a credential across a restart,
and reports the backend in `check`; on a machine without a TPM it reports the Locker
locked rather than falling back.
"""

import json
import os
import stat
import sys

import pytest

from test_service import GATEWAY, Running

FAKE = GATEWAY / "harness" / "fake_systemd_creds.py"


@pytest.fixture
def machine(tmp_path, monkeypatch):
    def make(tpm=True):
        d = tmp_path / "machine"
        d.mkdir()
        if tpm:
            (d / "tpm").write_bytes(os.urandom(32))
        tool = d / "bin" / "systemd-creds"
        tool.parent.mkdir()
        tool.write_text(f"#!/bin/sh\nFAKE_TPM_DIR={d} exec {sys.executable} {FAKE} \"$@\"\n")
        tool.chmod(tool.stat().st_mode | stat.S_IXUSR)
        monkeypatch.setenv("PATH", f"{tool.parent}:{os.environ['PATH']}")
        return d
    return make


def start(tmp_path):
    state = tmp_path / "service"
    state.mkdir(exist_ok=True)
    (state / "service.json").write_text(json.dumps({"locker": "linux-tpm"}))
    os.chmod(state / "service.json", 0o600)
    return Running(state).start()


def locker(s):
    return {c["check"]: c for c in s.ok("check")["checks"]}["locker"]


def test_the_service_seals_its_key_with_the_tpm_and_keeps_credentials(tmp_path, machine):
    d = machine()
    s = start(tmp_path)
    try:
        assert locker(s) == {"check": "locker", "status": "ok", "detail": "linux-tpm"}
        s.ok("http.credential", origin="https://api.example", header="Authorization", value="Bearer s3cret",
             idempotent=False)
        s.stop()
        s = start(tmp_path)
        assert locker(s)["status"] == "ok"
        accounts = s.ok("account.list")["accounts"]
        assert any(a["status"] == "available" for a in accounts), accounts
    finally:
        s.stop()
    calls = [json.loads(line)[0] for line in (d / "calls").read_text().splitlines()]
    assert calls[0] == "encrypt" and "decrypt" in calls
    assert not (s.state / "locker.kek").exists()  # no key file beside the data
    assert b"s3cret" not in (s.state / "broker.db").read_bytes()


def test_without_a_tpm_the_locker_is_locked_not_weakened(tmp_path, machine):
    machine(tpm=False)
    s = start(tmp_path)
    try:
        assert locker(s)["status"] == "fail" and "locker_locked" in locker(s)["detail"]
    finally:
        s.stop()
