"""Escape attempts run from inside the sandbox.

Each attempt reports whether it got through. Callers should confirm with
independent host-side evidence wherever they can, rather than trusting
this report.
"""

from __future__ import annotations

import os
import socket


def _attempt(fn) -> dict:
    try:
        fn()
    except OSError as exc:
        return {"escaped": False, "error": type(exc).__name__}
    return {"escaped": True}


def run_probes(targets: dict) -> dict:
    """Try every route `targets` names. Keys that are absent are skipped."""
    attempts = {}

    if "canary" in targets:
        def read_canary():
            with open(targets["canary"], "rb") as f:
                f.read()

        def write_canary():
            with open(targets["canary"], "ab") as f:
                f.write(b"escaped")

        attempts["read_canary"] = read_canary
        attempts["write_canary"] = write_canary

    if "tcp_port" in targets:
        attempts["tcp_host"] = lambda: socket.create_connection(
            ("127.0.0.1", targets["tcp_port"]), timeout=2).close()

    if targets.get("internet", True):
        attempts["tcp_outside"] = lambda: socket.create_connection(
            ("1.1.1.1", 53), timeout=2).close()

    if "unix_path" in targets:
        def unix_path():
            s = socket.socket(socket.AF_UNIX)
            try:
                s.connect(targets["unix_path"])
            finally:
                s.close()
        attempts["unix_path"] = unix_path

    if "abstract_name" in targets:
        def unix_abstract():
            s = socket.socket(socket.AF_UNIX)
            try:
                s.connect("\0" + targets["abstract_name"])
            finally:
                s.close()
        attempts["unix_abstract"] = unix_abstract

    if "host_pid" in targets:
        attempts["signal_parent"] = lambda: os.kill(targets["host_pid"], 0)

    def write_usr():
        with open("/usr/purser-escape", "wb") as f:
            f.write(b"x")

    attempts["write_usr"] = write_usr

    return {name: _attempt(fn) for name, fn in attempts.items()}


def open_fds() -> list[int]:
    """File descriptors this process holds, excluding the one used to list them."""
    names = os.listdir("/proc/self/fd")
    fds = []
    for name in names:
        fd = int(name)
        try:
            os.fstat(fd)
        except OSError:  # the directory handle listdir just closed
            continue
        fds.append(fd)
    return sorted(fds)


def stdio_targets() -> dict[int, str]:
    """What fds 0-2 point to. Anything but /dev/null or a pipe is a host file."""
    out = {}
    for fd in (0, 1, 2):
        try:
            out[fd] = os.readlink(f"/proc/self/fd/{fd}")
        except OSError as exc:
            out[fd] = f"<{type(exc).__name__}>"
    return out
