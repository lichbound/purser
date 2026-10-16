"""Runs inside the sandbox and tries to get out (phase 0 smoke test).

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
from harness.probes import run_probes  # noqa: E402


def main() -> None:
    sock = socket.socket(fileno=int(os.environ["FOURTH_FD"]))
    send_frame(sock, run_probes(recv_frame(sock)))


if __name__ == "__main__":
    main()
