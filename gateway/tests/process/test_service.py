"""Purser as a standing service (D28, phase 1), run the way a user runs it.

The service starts on its own (no harness, no control channel), keeps its
state and certificate across restarts, and takes operator operations only
on an owner-only socket. Test-only operations are refused and journaled.
Outcomes are checked from outside: file modes, the journal in the state
database, and a real agent built on the SDK.
"""

import base64
import json
import os
import selectors
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

from harness.http_service import Service as WebService

GATEWAY = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(GATEWAY / "sdk"))
from purser_client import Client, Denied, enroll  # noqa: E402

from purser.wire import recv_frame, send_frame  # noqa: E402  (the operator's own framing)

TEST_ONLY = ["peer.attach", "receiver.attach", "adapter.attach", "clock.advance", "clock.certain",
             "pause.arm", "resume", "journal", "journal.room", "issue_root", "revoke_grant",
             "human.register", "human.revoke", "session.register", "shutdown", "operation.origin"]


def purser_command(module: str, vulns=(), gateway: Path = GATEWAY) -> list[str]:
    """The installed command, or, for a vulnerable build, the test-only launcher of the same one."""
    if not vulns:
        return [sys.executable, "-m", module]
    return [sys.executable, str(gateway / "testsupport" / "lab_switches.py"), "--vulns", ",".join(vulns), module]


class Running:
    """One service process on a state directory."""

    def __init__(self, state: Path, vulns=(), args=()):
        self.state, self.vulns, self.args = state, vulns, list(args)
        self.proc = None

    def start(self):
        self.state.mkdir(parents=True, exist_ok=True)
        config = self.state / "service.json"
        values = json.loads(config.read_text()) if config.exists() else {}
        values.setdefault("locker", "file")  # Explicit lab profile; services default to TPM.
        config.write_text(json.dumps(values))
        config.chmod(0o600)
        cmd = [*purser_command("purser.service", self.vulns), "--state", str(self.state),
               "--remote-host", "127.0.0.1", "--remote-port", "0", *self.args]
        self.proc = subprocess.Popen(cmd, cwd=GATEWAY, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, text=True)
        self._wait_ready()
        return self

    def _wait_ready(self):
        # bind() creates the path before listen(), and the operator listener
        # starts before run() installs signal handlers. The flushed banner is
        # after both, including when a previous crash left a stale socket.
        deadline = time.monotonic() + 20
        self.startup_output = ""
        with selectors.DefaultSelector() as ready:
            ready.register(self.proc.stdout, selectors.EVENT_READ)
            while not any(line.startswith("purser service: state ")
                          for line in self.startup_output.splitlines(keepends=True) if line.endswith("\n")):
                if self.proc.poll() is not None:
                    raise AssertionError(f"service didn't start: {self.startup_output} {self.proc.communicate()}")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise AssertionError(f"service didn't become ready: {self.startup_output}")
                if ready.select(remaining):
                    self.startup_output += os.read(self.proc.stdout.fileno(), 65536).decode()

    def op(self, op, **args) -> dict:
        sock = socket.socket(socket.AF_UNIX)
        sock.connect(str(self.state / "operator.sock"))
        with sock:
            send_frame(sock, {"id": "t", "op": op, "args": args})
            return recv_frame(sock)

    def ok(self, op, **args):
        reply = self.op(op, **args)
        assert reply["ok"], reply
        return reply["result"]

    @property
    def gateway(self) -> str:
        return f"127.0.0.1:{self.ok('remote.port')['port']}"

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            self.proc.wait(20)
        return self.proc.returncode

    def journal(self) -> list[dict]:
        db = sqlite3.connect(self.state / "broker.db")
        try:
            return [json.loads(body) for (body,) in db.execute("SELECT body FROM journal ORDER BY seq")]
        finally:
            db.close()


@pytest.fixture
def service(tmp_path):
    running = []

    def start(vulns=(), state=None):
        r = Running(state or tmp_path / "service", vulns).start()
        running.append(r)
        return r

    yield start
    for r in running:
        r.stop()


def test_it_starts_alone_with_owner_only_state(service):
    s = service()
    status = s.ok("status")
    assert status["clock"]["certain"] and status["mail"] == "none"
    assert len(status["certificate_sha256"]) == 64
    for path, mode in ((s.state, 0o700), (s.state / "operator.sock", 0o600),
                       (s.state / "tls" / "key.pem", 0o600)):
        assert stat.S_IMODE(path.stat().st_mode) == mode, path


@pytest.mark.parametrize("vulns", [(), ("open_operator_socket",)], ids=["real", "open_operator_socket"])
def test_the_operator_socket_is_the_owners_alone(service, vulns):
    s = service(vulns)
    mode = stat.S_IMODE((s.state / "operator.sock").stat().st_mode)
    assert (mode & 0o077 != 0) is bool(vulns)


@pytest.mark.parametrize("op", TEST_ONLY)
def test_test_only_operations_are_refused_and_journaled(service, op):
    s = service()
    reply = s.op(op, point="send.handed", seconds=86400, peer="intruder", entries=1000)
    assert reply["error"] == {"code": "refused", "reason": "test_only"}
    assert {"kind": "operator_refused", "op": op} in [
        {k: e.get(k) for k in ("kind", "op")} for e in s.journal()]


@pytest.mark.parametrize("vulns", [(), ("operator_test_ops",)], ids=["real", "operator_test_ops"])
def test_a_service_cant_be_paused_or_read_unfiltered(service, vulns):
    s = service(vulns)
    armed = s.op("pause.arm", point="send.handed")
    unfiltered = s.op("journal")
    assert armed["ok"] is bool(vulns) and unfiltered["ok"] is bool(vulns)
    refused = [e["op"] for e in s.journal() if e["kind"] == "operator_refused"]
    assert refused == ([] if vulns else ["pause.arm", "journal"])


def test_one_service_per_state_directory(service, tmp_path):
    s = service()
    second = subprocess.run([sys.executable, "-m", "purser.service", "--state", str(s.state),
                             "--remote-port", "0"], cwd=GATEWAY, capture_output=True, text=True,
                            timeout=20)
    assert second.returncode != 0 and "another purser service" in second.stderr
    assert s.ok("status")  # the first one is undisturbed


def test_sigterm_stops_it_cleanly(service):
    s = service()
    assert s.stop() == 0
    assert not (s.state / "operator.sock").exists()
    assert "stopped" in s.proc.stdout.read()


@pytest.mark.realtime
def test_launcher_waits_for_listen_and_signal_readiness(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor, TimeoutError
    state = tmp_path / "delayed"
    state.mkdir()
    release = state / "release"
    child = tmp_path / "delayed_service.py"
    child.write_text('''import socket, sys, time
from pathlib import Path
state = Path(sys.argv[1])
listener = socket.socket(socket.AF_UNIX)
listener.bind(str(state / "operator.sock"))
while not (state / "release").exists():
    time.sleep(.01)
listener.listen(1)
print("purser service: state synthetic; remote synthetic; certificate synthetic", flush=True)
while True:
    time.sleep(1)
''')
    popen = subprocess.Popen
    def delayed(command, **options):
        return popen([sys.executable, str(child), str(state)], **options)
    monkeypatch.setattr(subprocess, "Popen", delayed)
    running = Running(state)
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(running.start)
        try:
            deadline = time.monotonic() + 5
            while not (state / "operator.sock").exists():
                assert time.monotonic() < deadline
                time.sleep(.01)
            # Merely seeing a bound socket must not let a test send or stop yet.
            with pytest.raises(TimeoutError): future.result(timeout=.1)
            release.touch()
            assert future.result(timeout=5) is running
        finally:
            release.touch()
            future.result(timeout=5)
            running.stop()


def test_an_agent_works_across_restarts_and_the_operator_can_stop_it(service, tmp_path):
    s = service()
    s.ok("store.create", object="obj-notes", data=base64.b64encode(b"week 42 notes").decode())
    root = s.ok("root.issue", holder="matt", ops=["read", "derive"], objects=["obj-notes"],
                expires_in=3600)["grant"]
    inv = s.ok("root.invite", grant=root, name="helper", ops=["read"], objects=["obj-notes"],
               expires_in=1800)
    pin = s.ok("status")["certificate_sha256"]
    assert inv["certificate_sha256"] == pin
    assert '"h_' not in json.dumps([s.ok("root.list"), inv])  # no handle leaves the gateway
    identity = enroll(s.gateway, code=inv["code"], fingerprint=inv["certificate_sha256"])
    with Client.remote(identity) as agent:
        assert agent.read("obj-notes").data == b"week 42 notes"

    # A restart keeps state, grants, and the certificate: the agent's pin still holds.
    s.stop()
    s = service(state=s.state)
    assert s.ok("status")["certificate_sha256"] == pin
    identity.address = s.gateway
    with Client.remote(identity) as agent:
        assert agent.read("obj-notes").data == b"week 42 notes"
        s.ok("root.revoke", grant=root)
        with pytest.raises(Denied, match="revoked"):
            agent.read("obj-notes")
    actions = [e.get("action") for e in s.journal() if e["kind"] == "operator"]
    assert {"store.create", "root.issue", "root.invite"} <= set(actions)
    assert any(e["kind"] == "revoke" and e.get("by") == "operator" for e in s.journal())


def test_a_credential_is_used_but_never_recorded_or_shown(service):
    api = WebService()
    try:
        s = service()
        secret = "Bearer sk_live_service_0123456789"
        s.ok("http.credential", origin=api.origin, header="Authorization", value=secret,
             idempotent=True)
        root = s.ok("root.issue", holder="matt", ops=["http", "derive"], expires_in=3600,
                    endpoints=[f"POST {api.origin}/v1/things"], pools={"policy:api": 2})["grant"]
        inv = s.ok("root.invite", grant=root, name="caller", ops=["http"],
                   endpoints=[f"POST {api.origin}/v1/things"], expires_in=600)
        identity = enroll(s.gateway, code=inv["code"], fingerprint=inv["certificate_sha256"])
        with Client.remote(identity) as agent:
            out = agent.http("POST", api.origin + "/v1/things", idem="t-1", body=b"{}")
        assert out.succeeded and api.log[0]["headers"]["authorization"] == secret
        recorded = (s.state / "broker.db").read_bytes()
        shown = json.dumps([s.ok("status"), s.ok("root.list")] + s.journal())
        assert "sk_live_service" not in shown
        assert any(e.get("action") == "http.credential" and e.get("origin") == api.origin
                   for e in s.journal())
        assert recorded.count(b"sk_live_service") == 0  # encrypted at rest, absent from the journal
    finally:
        api.close()


def test_purser_admin_drives_it(service, tmp_path):
    s = service()
    notes = tmp_path / "notes.txt"
    notes.write_text("hello")
    admin = lambda *a: subprocess.run(  # noqa: E731
        [sys.executable, "-m", "purser.admin", "--state", str(s.state), *a], cwd=GATEWAY,
        capture_output=True, text=True, timeout=20)
    assert json.loads(admin("doc", "add", "obj-notes", str(notes)).stdout) == {"added": "obj-notes"}
    root = json.loads(admin("root", "issue", "--holder", "matt", "--ops", "read,derive",
                            "--objects", "obj-notes", "--expires-in", "600",
                            "--pool", "p=3").stdout)["grant"]
    listed = json.loads(admin("root", "list").stdout)["roots"]
    assert [r["grant"] for r in listed] == [root] and listed[0]["status"] == "active"
    refused = admin("root", "revoke", "g-nope")
    assert refused.returncode == 1 and "unknown_root" in refused.stderr
    s.stop()
    gone = admin("status")
    assert gone.returncode == 1 and "is it running" in gone.stderr


# ---- phase 3: settling and health on their own ---------------------------------------

def test_an_uncertain_request_settles_without_anyone_asking(tmp_path):
    api = WebService(slow_seconds=1.5)
    s = Running(tmp_path / "service", args=["--settle-seconds", "1", "--http-timeout", "0.5"]).start()
    try:
        s.ok("http.credential", origin=api.origin, header="Authorization", value="Bearer x", idempotent=True)
        root = s.ok("root.issue", holder="matt", ops=["http", "derive"], expires_in=3600,
                    endpoints=[f"POST {api.origin}/slow"], pools={"api": 2})["grant"]
        inv = s.ok("root.invite", grant=root, name="caller", ops=["http"],
                   endpoints=[f"POST {api.origin}/slow"], expires_in=600)
        identity = enroll(s.gateway, code=inv["code"], fingerprint=inv["certificate_sha256"])
        with Client.remote(identity) as agent:
            assert agent.http("POST", api.origin + "/slow", idem="s-1", body=b"{}").uncertain
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            [effect] = s.ok("view.effects")["effects"]
            if effect["status"] == "accepted":
                break
            time.sleep(0.25)
        assert (effect["status"], effect["reservation"]) == ("accepted", "spent")
        assert len(api.effects()) == 1  # the resend was a replay of the same key
        settling = s.ok("status")["settling"]
        assert settling["settled"] >= 1 and settling["error"] is None
        assert not any(e.get("action") == "reconcile" for e in s.journal())  # no operator asked
    finally:
        s.stop()
        api.close()


def test_health_checks_reach_each_tool_without_an_effect(tmp_path):
    api = WebService()
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    dead = f"http://127.0.0.1:{closed.getsockname()[1]}"
    closed.close()
    s = Running(tmp_path / "service", args=["--health-seconds", "1"]).start()
    try:
        for origin in (api.origin, dead):
            s.ok("http.credential", origin=origin, header="Authorization", value="Bearer x")
        names = {a["config"]["origin"]: a["name"] for a in s.ok("view.accounts")["accounts"]}
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            tools = s.ok("status")["health"]["tools"]
            if names[api.origin] in tools and names[dead] in tools:
                break
            time.sleep(0.25)
        assert tools[names[api.origin]]["ok"] and not tools[names[dead]]["ok"]
        assert api.log == []  # reached, and no request sent
    finally:
        s.stop()
        api.close()


def test_the_service_migrates_an_older_state_and_says_so(tmp_path):
    """A state directory from step 27 opens under today's service: migrated, copied first, logged."""
    import shutil
    from purser import migrations
    state = tmp_path / "service"
    state.mkdir(mode=0o700)
    shutil.copy(GATEWAY / "tests" / "fixtures" / "state-step27" / "broker.db", state / "broker.db")
    s = Running(state).start()
    try:
        assert s.ok("status")["schema"] == migrations.LATEST
        assert list(state.glob("broker.db.v0-*.bak"))
    finally:
        s.stop()
    assert "migrated state from schema 0" in s.startup_output + s.proc.stdout.read()


@pytest.mark.parametrize("command", [
    ["purser.service"], ["purser.admin", "init"], ["purser.admin", "upgrade", "v9.9.9"],
    ["purser.admin", "restore", "somewhere"], ["purser.admin", "pane", "--port", "0"], ["purser.admin", "status"]],
    ids=lambda c: "-".join(c[:2]))
def test_an_installed_command_cant_turn_a_protection_off(tmp_path, command):
    """The controls that make a broken build are for tests: no option reaches them (step 62)."""
    module, *rest = command
    for flag in (["--vulns", "no_commit_recheck"], ["--vulns=no_commit_recheck"]):
        out = subprocess.run([sys.executable, "-m", module, "--state", str(tmp_path / "service"), *rest, *flag],
                             cwd=GATEWAY, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20)
        assert out.returncode == 2 and "unrecognized arguments: --vulns" in out.stderr
        assert not (tmp_path / "service").exists()  # refused before anything was made
