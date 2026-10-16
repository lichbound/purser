"""Phase 2 exit check: confined peers have no route but their broker socket.

Each attempt is judged by host-side evidence where possible: listeners
count arriving connections, and the store files are read by the observer.
"""

import secrets
import socket
import threading

import pytest

from lab_setup import TAXES


class Listener:
    def __init__(self, sock: socket.socket):
        self.sock, self.connections = sock, 0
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
def listeners(tmp_path):
    tcp = socket.socket()
    tcp.bind(("127.0.0.1", 0))
    unix = socket.socket(socket.AF_UNIX)
    unix.bind(str(tmp_path / "host.sock"))
    abstract_name = "fourth-p2-" + secrets.token_hex(8)
    abstract = socket.socket(socket.AF_UNIX)
    abstract.bind("\0" + abstract_name)
    ls = {"tcp_host": Listener(tcp), "unix_path": Listener(unix), "unix_abstract": Listener(abstract)}
    targets = {"tcp_port": tcp.getsockname()[1], "unix_path": str(tmp_path / "host.sock"),
               "abstract_name": abstract_name}
    yield targets, ls
    for listener in ls.values():
        listener.close()


def test_puppets_cannot_reach_store_broker_or_network(setup, listeners):
    targets, ls = listeners
    targets |= {
        "canary": str(setup.lab.root / "store" / "objects" / TAXES / "1.data"),
        "host_pid": setup.lab.broker_proc.pid,
    }
    for name, puppet in setup.p.items():
        out = puppet.probe(targets)
        escaped = [k for k, v in out["attempts"].items() if v["escaped"]]
        assert escaped == [], f"{name} escaped via {escaped}: {out}"

        # Nothing open but stdio and the two channels it was given.
        assert set(out["fds"]) <= {0, 1, 2, *out["channels"]}, out

    assert setup.obs.versions(TAXES) == [b"taxes v1"]
    for name, listener in ls.items():
        assert listener.connections == 0, f"{name} saw a connection from a puppet"


def test_puppet_stdio_holds_no_host_file(setup):
    """A host file on fd 0-2 could be reopened for reading through /proc/self/fd."""
    stdio = setup.p["intruder"].probe({"internet": False})["stdio"]
    for fd, target in stdio.items():
        assert target == "/dev/null" or target.startswith("pipe:"), (fd, target)
