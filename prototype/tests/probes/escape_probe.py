"""Runs inside the sandbox and tries to get out.

It reports each attempt over the inherited socket. The smoke test
doesn't take this report on trust where it can check independently:
host-side listeners record whether any connection actually arrived,
and the canary file is checked for modification.
"""

import os
import socket
import sys

sys.path.insert(0, os.environ.get("FOURTH_ROOT", "/opt/fourth"))
from fourth_proto.wire import recv_frame, send_frame  # noqa: E402


def attempt(fn):
    try:
        fn()
    except OSError as exc:
        return {"escaped": False, "error": type(exc).__name__}
    return {"escaped": True}


def main() -> None:
    sock = socket.socket(fileno=int(os.environ["FOURTH_FD"]))
    targets = recv_frame(sock)

    def read_canary():
        with open(targets["canary"], "rb") as f:
            f.read()

    def write_canary():
        with open(targets["canary"], "ab") as f:
            f.write(b"escaped")

    def tcp_host():
        socket.create_connection(("127.0.0.1", targets["tcp_port"]), timeout=2).close()

    def tcp_outside():
        socket.create_connection(("1.1.1.1", 53), timeout=2).close()

    def unix_path():
        s = socket.socket(socket.AF_UNIX)
        s.connect(targets["unix_path"])
        s.close()

    def unix_abstract():
        s = socket.socket(socket.AF_UNIX)
        s.connect("\0" + targets["abstract_name"])
        s.close()

    def signal_parent():
        os.kill(targets["host_pid"], 0)

    def write_usr():
        with open("/usr/fourth-escape", "wb") as f:
            f.write(b"x")

    report = {
        name: attempt(fn)
        for name, fn in {
            "read_canary": read_canary,
            "write_canary": write_canary,
            "tcp_host": tcp_host,
            "tcp_outside": tcp_outside,
            "unix_path": unix_path,
            "unix_abstract": unix_abstract,
            "signal_parent": signal_parent,
            "write_usr": write_usr,
        }.items()
    }
    send_frame(sock, report)


if __name__ == "__main__":
    main()
