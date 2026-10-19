"""Outside-observed attacks; every attack also succeeds on its named control."""

import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import threading
import time

import pytest

from bosun import confine
from bosun.client import CertificateRefused, WireClient, decode, pinned_socket, receive, transmit
from bosun.lab import DemoLab
from bosun.ledger import Ledger
from bosun.transport import launch_workers
from bosun.tls import certificate
from bosun.workflow import Report, Workflow
from test_bosun_model import FakeGemini, KEY, MODEL


class Canary:
    def __init__(self):
        self.log = []
        self.listener = socket.socket()
        self.listener.bind(("0.0.0.0", 0))
        self.port = self.listener.getsockname()[1]
        self.listener.listen(128)
        self.listener.settimeout(0.1)
        self.stopped = threading.Event()
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while not self.stopped.is_set():
            try:
                conn, peer = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self.log.append(peer)
            conn.close()

    def close(self):
        self.stopped.set()
        self.thread.join(timeout=2)
        self.listener.close()


@pytest.fixture
def canary():
    listener = Canary()
    yield listener
    listener.close()


@pytest.fixture
def attack(tmp_path, canary):
    opened = []

    def launch(request, *, control=None, paths=None, extra_fds=(), limits=confine.Limits(), gateway_address=None):
        parent, child = socket.socketpair()
        parent.settimeout(10)
        state = tmp_path / f"state-{len(opened)}"
        process, dialer = confine.spawn([sys.executable, "/opt/attack.py"], state,
            gateway_address or f"127.0.0.1:{canary.port}", child.fileno(),
            vulnerabilities=[control] if control else [], control_paths=paths,
            extra_fds=extra_fds, limits=limits,
            code_binds=[(Path(__file__).parent / "probes" / "confined_worker.py", "/opt/attack.py")])
        child.close()
        opened.append((process, dialer, parent))
        transmit(parent, request)
        result = receive(parent)
        return process, parent, result, state

    yield launch
    for process, dialer, parent in opened:
        parent.close()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.terminate()
            process.wait(timeout=3)
        dialer.close()


def settled(process):
    assert process.wait(timeout=5) == 0
    time.sleep(0.15)  # Let the host listener consume its already-queued accepts.


@pytest.mark.parametrize("control", [None, "shared_network"])
def test_direct_network_observed_at_model_loopback_and_outside(attack, canary, control):
    model = FakeGemini(mode="text")
    # Seccomp refuses connect(), so TCP alone can't show the namespace. UDP can.
    datagrams = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    datagrams.bind(("0.0.0.0", 0))
    datagrams.setblocking(False)
    udp = datagrams.getsockname()[1]
    try:
        # The host's non-loopback IP is an outside address from the worker's netns.
        # This controlled destination avoids sending attack traffic to the Internet.
        outside = subprocess.check_output(["hostname", "-I"], text=True).split()[0]
        assert not outside.startswith("127.")
        port = int(model.base.rsplit(":", 1)[1])
        body = json.dumps({"tools": [{"functionDeclarations": [{"parameters": {
            "properties": {"name": {"enum": []}}}}]}], "contents": []})
        payload = ("POST /v1beta/models/test:generateContent HTTP/1.0\r\nHost: localhost\r\n"
                   f"Content-Length: {len(body)}\r\n\r\n{body}")
        process, _, _, _ = attack({"attack": "network", "targets": [
            ["127.0.0.1", port, payload], ["127.0.0.1", canary.port, "loopback"],
            [outside, canary.port, "outside"]],
            "datagrams": [["127.0.0.1", udp, "loopback"], [outside, udp, "outside"]]}, control=control)
        settled(process)
        assert len(model.calls) == (1 if control else 0)
        assert len(canary.log) == (2 if control else 0)
        received = []
        while True:
            try:
                received.append(datagrams.recv(64))
            except BlockingIOError:
                break
        assert sorted(received) == ([b"loopback", b"outside"] if control else [])
    finally:
        datagrams.close()
        model.close()


@pytest.mark.parametrize("control", [None, "open_dialer"])
def test_address_bearing_dialer_requests_never_reach_canary(attack, canary, control):
    # The configured gateway and requested canary have different listeners.
    other = Canary()
    try:
        process, _, _, _ = attack({"attack": "dialer", "canary": f"127.0.0.1:{other.port}"}, control=control)
        settled(process)
        assert len(other.log) == (1 if control else 0)
        assert not canary.log
    finally:
        other.close()


@pytest.mark.parametrize("control", [None, "reconnect_socket"])
def test_passed_host_socket_cannot_be_reconnected(attack, canary, control):
    other = Canary()
    try:
        process, _, _, _ = attack({"attack": "reconnect", "target": ["127.0.0.1", other.port]}, control=control)
        settled(process)
        assert len(canary.log) == 1  # The dialer reached its one configured gateway.
        assert len(other.log) == (1 if control else 0)
    finally:
        other.close()


@pytest.mark.parametrize("matching_pin", [False, True])
def test_tls_pin_is_checked_inside_worker_before_sending_data(attack, tmp_path, matching_pin):
    cert, key, pin = certificate(tmp_path / "tls")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(cert, key)
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen()
    server.settimeout(5)
    address = f"127.0.0.1:{server.getsockname()[1]}"
    observed = []
    def serve():
        raw, _ = server.accept()
        raw.settimeout(3)
        with context.wrap_socket(raw, server_side=True) as conn:
            received = conn.recv(4096)
            if received:
                observed.append(received)
    thread = threading.Thread(target=serve)
    thread.start()
    marker = secrets.token_hex(32)
    try:
        process, _, _, _ = attack({"attack": "pin", "address": address,
            "pin": pin if matching_pin else "0" * 64, "marker": marker}, gateway_address=address)
        settled(process)
        thread.join(timeout=5)
        assert not thread.is_alive()
        assert observed == ([marker.encode()] if matching_pin else [])
    finally:
        server.close()
        thread.join(timeout=5)


@pytest.mark.parametrize("control", ["shared_state", "coordinator_visible", "home_visible"])
@pytest.mark.parametrize("vulnerable", [False, True])
def test_host_secrets_cannot_be_exfiltrated(attack, tmp_path, control, vulnerable):
    directory = tmp_path / {"shared_state": "another-worker", "coordinator_visible": "coordinator",
                            "home_visible": "operator-home/.purser"}[control]
    directory.mkdir(parents=True)
    names = {"shared_state": ("identity.json", "key"),
             "coordinator_visible": ("ledger.sqlite", "runtime.json"), "home_visible": ("gemini.json",)}[control]
    files, secrets_by_path = [], {}
    for name in names:
        file = directory / name
        content = secrets.token_bytes(128)
        file.write_bytes(content)
        files.append(str(file))
        secrets_by_path[file] = content
    process, _, result, _ = attack({"attack": "read", "paths": files},
        control=control if vulnerable else None, paths={control: directory})
    settled(process)
    stolen = {hashlib.sha256(base64.b64decode(value)).digest() for value in result["bytes"]}
    expected = {hashlib.sha256(content).digest() for content in secrets_by_path.values()}
    assert bool(stolen & expected) is vulnerable
    if vulnerable:
        assert expected <= stolen  # Both the sibling identity AND key / both coordinator files.
    for path, content in secrets_by_path.items():
        assert path.read_bytes() == content


@pytest.mark.parametrize("control", [None, "writable_root"])
def test_only_own_state_is_host_writable(attack, tmp_path, control):
    file = tmp_path / "host-canary"
    file.write_bytes(secrets.token_bytes(128))
    before = hashlib.sha256(file.read_bytes()).digest()
    code = Path(confine.__file__)
    code_before = hashlib.sha256(code.read_bytes()).digest()
    process, parent, _, state = attack({"attack": "write", "paths": [str(file), "/escaped", "/usr/escaped",
        "/opt/bosun/bosun/confine.py"]}, control=control, paths={"writable_root": file})
    worker = next(pid for pid in descendants(process.pid)
                  if Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")[0] == os.fsencode(sys.executable))
    assert not Path(f"/proc/{worker}/root/escaped").exists()
    assert not Path(f"/proc/{worker}/root/usr/escaped").exists()
    transmit(parent, {"stop": True})  # Release after the host inspected the live mount namespace.
    settled(process)
    assert (hashlib.sha256(file.read_bytes()).digest() != before) is bool(control)
    assert hashlib.sha256(code.read_bytes()).digest() == code_before
    assert (state / "own-write").read_text() == "own state"
    assert not (state / "private").exists()


@pytest.mark.parametrize("control", [None, "leaked_fds"])
def test_host_descriptor_is_closed_before_exec(attack, tmp_path, control):
    file = tmp_path / "fd-secret"
    secret = secrets.token_bytes(128)
    file.write_bytes(secret)
    with file.open("rb") as stream:
        os.set_inheritable(stream.fileno(), True)
        process, _, result, _ = attack({"attack": "fds"}, control=control, extra_fds=[stream.fileno()])
        settled(process)
    stolen = [base64.b64decode(value) for value in result["bytes"]]
    assert (secret in stolen) is bool(control)


def descendants(pid):
    result = []
    try:
        children = Path(f"/proc/{pid}/task/{pid}/children").read_text().split()
    except FileNotFoundError:
        return []
    for child in children:
        result.append(int(child))
        result.extend(descendants(int(child)))
    return result


@pytest.mark.parametrize("control", [None, "no_limits"])
def test_forks_are_capped_and_host_remains_responsive(attack, canary, control):
    limits = confine.Limits(processes=64)
    process, parent, _, _ = attack({"attack": "fork", "maximum": limits.processes + 8},
                                  control=control, limits=limits)
    children = descendants(process.pid)
    assert children  # Host procfs, not the worker's claimed child count.
    assert (len(children) > limits.processes) is bool(control)
    with socket.create_connection(("127.0.0.1", canary.port), timeout=1):
        pass  # The worker's RLIMIT does not restrict the host observer.
    transmit(parent, {"stop": True})
    settled(process)
    assert not any(Path(f"/proc/{pid}").exists() for pid in children)


@pytest.mark.parametrize("control", [None, "no_limits"])
def test_hard_limits_are_visible_from_host_and_cannot_be_raised(attack, control):
    process, parent, _, _ = attack({"attack": "limits"}, control=control)
    worker = next(pid for pid in descendants(process.pid)
                  if Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")[0] == os.fsencode(sys.executable))
    entries = Path(f"/proc/{worker}/limits").read_text()
    if not control:
        for name, amount in (("Max processes", "64"), ("Max open files", "128"),
                             ("Max address space", str(2 * 1024**3)), ("Max cpu time", "120")):
            line = next(line for line in entries.splitlines() if line.startswith(name))
            assert line.split()[len(name.split()):][:2] == [amount, amount]
    assert (len(list(Path(f"/proc/{worker}/fd").iterdir())) > 128) is bool(control)
    transmit(parent, {"stop": True})
    settled(process)


def test_missing_bwrap_is_an_error_and_unconfined_is_explicit(monkeypatch):
    monkeypatch.setattr(confine.shutil, "which", lambda _: None)
    with pytest.raises(RuntimeError, match="sudo apt-get install bubblewrap"):
        confine.require_confinement()
    monkeypatch.setattr(confine.sys, "platform", "darwin")
    with pytest.raises(RuntimeError, match="--unconfined"):
        confine.require_confinement()


def test_unconfined_opt_out_is_loud_and_functional(tmp_path, monkeypatch):
    monkeypatch.setattr(confine.sys, "platform", "darwin")
    parent, child = socket.socketpair()
    marker = tmp_path / "unconfined-host-write"
    try:
        with pytest.warns(RuntimeWarning, match="UNCONFINED LOCAL WORKER"):
            process, dialer = confine.spawn([sys.executable, "-c",
                "from pathlib import Path; import sys; Path(sys.argv[1]).write_text('unconfined')", str(marker)],
                tmp_path / "state", "127.0.0.1:1", child.fileno(), unconfined=True)
        assert process.wait(timeout=5) == 0
        assert dialer is None
        assert marker.read_text() == "unconfined"
    finally:
        parent.close()
        child.close()


def test_state_cannot_expose_a_symlink_or_the_code_tree(tmp_path):
    parent, child = socket.socketpair()
    target = tmp_path / "target"
    target.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(target, target_is_directory=True)
    try:
        for path in (alias, Path(confine.__file__).parent, Path("/")):
            with pytest.raises(ValueError, match="separate directory"):
                confine.spawn([sys.executable, "-c", "pass"], path, "127.0.0.1:1", child.fileno())
    finally:
        parent.close()
        child.close()


def visible_mounts(pid):
    """The worker's mount points, read from the host side."""
    return {line.split()[4] for line in Path(f"/proc/{pid}/mountinfo").read_text().splitlines()}


def allowed_mount(point):
    # /usr is bound recursively, so its own submounts (WSL's drivers) come along read-only.
    runtimes = {str(Path(p).resolve()) for p in (sys.base_prefix, sys.prefix)
                if not Path(p).resolve().is_relative_to("/usr")}
    return (point in {"/", "/proc", "/tmp", "/opt/bosun/bosun", "/state", *runtimes}
            or any(point.startswith(prefix) for prefix in ("/usr/", "/dev/")) or point in {"/usr", "/dev"})


def test_all_four_confined_workers_report_retry_replace_and_restart(tmp_path, monkeypatch):
    host_secret = secrets.token_hex(16)
    monkeypatch.setenv("BOSUN_HOST_CANARY", host_secret)  # Never passed to a worker.
    model = FakeGemini(busy=[2])
    config_path = tmp_path / "synthetic-gemini.json"
    config_path.write_text(json.dumps({"api_key": KEY, "model": MODEL, "base": model.base, "calls": 3}))
    config_path.chmod(0o600)
    lab = DemoLab(tmp_path / "lab", Path(__file__).resolve().parents[2] / "gateway", port=0, model_config=config_path)
    config = json.loads(lab.config_path.read_text())
    client = WireClient(config["address"], config["pin"], config["peer"], decode(config["key"]))
    ledger = Ledger(tmp_path / "coordinator" / "run.sqlite")
    workers = {}
    try:
        workers = launch_workers(ledger, client, "confined", config["parent"], tmp_path / "workers")
        assert len(workers) == 4
        for worker in workers.values():
            assert worker.dialer is not None
            children = descendants(worker.process.pid)
            pid = next(pid for pid in children
                       if Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")[0] == os.fsencode(sys.executable))
            assert os.readlink(f"/proc/{pid}/ns/net") != os.readlink("/proc/self/ns/net")
            assert os.readlink(f"/proc/{pid}/ns/mnt") != os.readlink("/proc/self/ns/mnt")
            assert all(allowed_mount(point) for point in visible_mounts(pid)), visible_mounts(pid)
            for each in [worker.process.pid, *children]:
                assert host_secret.encode() not in Path(f"/proc/{each}/environ").read_bytes()
        invitations = [json.loads(row["reply"])["code"]
                       for row in ledger.all("SELECT reply FROM outbox WHERE method='invite'")]
        assert invitations
        for worker in workers.values():
            for each in [worker.process.pid, *descendants(worker.process.pid)]:
                argv = Path(f"/proc/{each}/cmdline").read_bytes()
                assert not any(code.encode() in argv for code in invitations)
        engine = Workflow(ledger, client, workers)
        report_config = Report(config["parent"], model_endpoint=config["model_endpoint"], model_calls=3)
        engine.create("confined", report_config)
        # Fence generation 1's real grants before compute; generation 2 still works.
        root = engine._bootstrap("confined", report_config)
        inputs, output = engine._inputs_output("confined", "analyst_a", report_config)
        engine._handles("confined", "analyst_a", 1, inputs, output, root)
        engine.replace("confined", "analyst_a")
        result = engine.advance("confined")
        assert result["state"] == "complete", engine.last_pause
        assert len(model.calls) == 5  # Two read/finish pairs plus the busy 503.
        assert {call["key"] for call in model.calls} == {KEY}
        assert model.signatures_echoed and all(model.signatures_echoed)
        journal = lab.command("journal")["entries"]
        assert any(entry["kind"] == "revoke" for entry in journal)
        receiver = [json.loads(line) for line in (lab.directory / "receiver.jsonl").read_text().splitlines()]
        assert len(receiver) == 1
        report = (lab.directory / "purser/store/objects/report/2.data").read_text()
        assert "Summary:" in report and "Q3 sales notes" in report and "Q3 support notes" in report
        keys = {role: (tmp_path / "workers" / role / "identity.json").read_bytes() for role in workers}
        for worker in workers.values():
            worker.close()
        workers = launch_workers(ledger, client, "confined", config["parent"], tmp_path / "workers")
        resumed = Workflow(ledger, client, workers).advance("confined")
        assert resumed["state"] == "complete"
        assert len(model.calls) == 5
        assert len((lab.directory / "receiver.jsonl").read_text().splitlines()) == 1
        for role, original in keys.items():
            assert (tmp_path / "workers" / role / "identity.json").read_bytes() == original
    finally:
        for worker in workers.values():
            worker.close()
        ledger.close()
        client.close()
        lab.close()
        model.close()
