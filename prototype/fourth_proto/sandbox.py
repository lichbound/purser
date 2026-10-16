"""Launch a process confined by bubblewrap.

The confined process gets a read-only /usr, a private /tmp, no network
(its own network namespace with only loopback), no view of the host
filesystem beyond explicit read-only binds, and exactly one inherited
socket. Every route to the store, the receiver, or the broker's state
has to go through that socket.
"""

from __future__ import annotations

import shutil
import socket
import subprocess
from pathlib import Path
from typing import Sequence

# Confined code finds its inherited socket's fd number in this variable.
FD_ENV = "FOURTH_FD"


def bwrap_path() -> str:
    path = shutil.which("bwrap")
    if path is None:
        raise RuntimeError("bubblewrap (bwrap) is not installed")
    return path


def bwrap_argv(
    command: Sequence[str],
    fd: int,
    ro_binds: Sequence[tuple[Path, str]] = (),
) -> list[str]:
    argv = [
        bwrap_path(),
        "--unshare-all",          # user, ipc, pid, net, uts, cgroup namespaces
        "--die-with-parent",
        "--new-session",          # no TIOCSTI into the parent's terminal
        "--clearenv",
        "--setenv", "PATH", "/usr/bin",
        "--setenv", FD_ENV, str(fd),
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/bin", "/bin",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64",
        "--proc", "/proc",
        "--dev", "/dev",
        "--tmpfs", "/tmp",
        "--chdir", "/tmp",
    ]
    for src, dest in ro_binds:
        argv += ["--ro-bind", str(src), dest]
    return argv + ["--", *command]


def spawn_confined(
    command: Sequence[str],
    ro_binds: Sequence[tuple[Path, str]] = (),
) -> tuple[subprocess.Popen, socket.socket]:
    """Start `command` in the sandbox. Returns the process and our end of its socket."""
    ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        fd = theirs.fileno()
        proc = subprocess.Popen(
            bwrap_argv(command, fd, ro_binds),
            pass_fds=(fd,),
            stdin=subprocess.DEVNULL,
        )
    finally:
        theirs.close()
    return proc, ours
