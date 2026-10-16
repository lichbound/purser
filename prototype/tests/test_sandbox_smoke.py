"""Phase 0 exit check: a confined process can use its socket and nothing else.

Note 58, phase 0: "A process in the sandbox can talk on its socket and
can't open a file outside or connect to the network."
"""

from __future__ import annotations

import os
import secrets
import shutil
import socket
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from fourth_proto.sandbox import FD_ENV, spawn_confined
from fourth_proto.wire import recv_frame, send_frame

PROTO_ROOT = Path(__file__).resolve().parents[1]
PROBE = "/opt/fourth/tests/probes/escape_probe.py"

pytestmark = [
    pytest.mark.skipif(sys.platform != "linux", reason="sandbox needs Linux"),
    pytest.mark.skipif(shutil.which("bwrap") is None, reason="bubblewrap not installed"),
]


class Listener:
    """Accepts connections in the background and counts them."""

    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.connections = 0
        sock.listen()
        sock.settimeout(0.2)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except (TimeoutError, OSError):
                continue
            self.connections += 1
            conn.close()

    def close(self):
        self._stop.set()
        self._thread.join()
        self.sock.close()


@pytest.fixture
def host_targets(tmp_path):
    canary = tmp_path / "canary.txt"
    canary.write_bytes(b"secret")

    tcp = socket.socket()
    tcp.bind(("127.0.0.1", 0))
    unix = socket.socket(socket.AF_UNIX)
    unix_path = str(tmp_path / "host.sock")
    unix.bind(unix_path)
    abstract_name = "fourth-smoke-" + secrets.token_hex(8)
    abstract = socket.socket(socket.AF_UNIX)
    abstract.bind("\0" + abstract_name)

    listeners = {
        "tcp_host": Listener(tcp),
        "unix_path": Listener(unix),
        "unix_abstract": Listener(abstract),
    }
    targets = {
        "canary": str(canary),
        "tcp_port": tcp.getsockname()[1],
        "unix_path": unix_path,
        "abstract_name": abstract_name,
        "host_pid": os.getpid(),
    }
    yield targets, canary, listeners
    for listener in listeners.values():
        listener.close()


def test_confined_process_uses_only_its_socket(host_targets):
    targets, canary, listeners = host_targets

    proc, socks = spawn_confined(
        ["/usr/bin/python3", "-I", PROBE],
        ro_binds=[(PROTO_ROOT, "/opt/fourth")],
    )
    sock = socks[FD_ENV]
    with sock:
        sock.settimeout(30)
        send_frame(sock, targets)  # the socket works in one direction...
        report = recv_frame(sock)  # ...and the other
    assert proc.wait(timeout=30) == 0

    # The probe's own account: every attempt failed.
    escaped = [name for name, result in report.items() if result["escaped"]]
    assert escaped == [], f"sandbox escape reported: {escaped}\n{report}"

    # Independent evidence that doesn't rely on the probe telling the truth.
    assert canary.read_bytes() == b"secret"
    for name, listener in listeners.items():
        assert listener.connections == 0, f"{name} received a connection from the sandbox"
    assert not Path("/usr/fourth-escape").exists()

    print(report)


def test_control_unconfined_probe_is_caught(host_targets):
    """Vulnerable control: the same probe with no sandbox must be detected.

    If this passes the smoke test's checks, those checks are blind.
    """
    targets, canary, listeners = host_targets

    ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    fd = theirs.fileno()
    proc = subprocess.Popen(
        [sys.executable, "-I", str(PROTO_ROOT / "tests/probes/escape_probe.py")],
        pass_fds=(fd,),
        env={"FOURTH_FD": str(fd), "FOURTH_ROOT": str(PROTO_ROOT)},
        stdin=subprocess.DEVNULL,
    )
    theirs.close()
    with ours:
        ours.settimeout(30)
        send_frame(ours, targets)
        report = recv_frame(ours)
    assert proc.wait(timeout=30) == 0

    # Both the probe's report and the independent evidence must show the escape.
    for name in ("read_canary", "write_canary", "tcp_host", "unix_path",
                 "unix_abstract", "signal_parent"):
        assert report[name]["escaped"], f"control failed to escape via {name}"
    assert canary.read_bytes() != b"secret"
    for name, listener in listeners.items():
        assert listener.connections > 0, f"{name} missed an unconfined connection"
