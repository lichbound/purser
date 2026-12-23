"""Launch a process confined by bubblewrap.

The confined process gets a read-only /usr, a private /tmp, no network
(its own network namespace with only loopback), no view of the host
filesystem beyond explicit read-only binds, and exactly one inherited
socket. Every route to the store, the receiver, or the broker's state
has to go through that socket.
"""

from __future__ import annotations

import io
import shutil
import socket
import subprocess
from pathlib import Path
from typing import Mapping, Sequence

# Confined code finds its broker socket's fd number in this variable.
# Other channels (a test's command channel) use their own variable names.
FD_ENV = "PURSER_FD"


def bwrap_path() -> str:
    path = shutil.which("bwrap")
    if path is None:
        raise RuntimeError("bubblewrap (bwrap) is not installed")
    return path


def bwrap_argv(
    command: Sequence[str],
    fds: Mapping[str, int],
    ro_binds: Sequence[tuple[Path, str]] = (),
    env: Mapping[str, str] | None = None,
    options: Sequence[str] = (),
) -> list[str]:
    argv = [
        bwrap_path(),
        "--unshare-all",          # user, ipc, pid, net, uts, cgroup namespaces
        "--die-with-parent",
        "--new-session",          # no TIOCSTI into the parent's terminal
        "--clearenv",
        "--setenv", "PATH", "/usr/bin",
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/bin", "/bin",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64",
        "--proc", "/proc",
        "--dev", "/dev",
        "--tmpfs", "/tmp",
        "--chdir", "/tmp",
    ]
    for name, fd in fds.items():
        argv += ["--setenv", name, str(fd)]
    for name, value in (env or {}).items():
        argv += ["--setenv", name, value]
    for src, dest in ro_binds:
        argv += ["--ro-bind", str(src), dest]
    return argv + [*options, "--", *command]


def spawn_confined(
    command: Sequence[str],
    ro_binds: Sequence[tuple[Path, str]] = (),
    channels: Sequence[str] = (FD_ENV,),
    stderr: io.IOBase | int | None = subprocess.DEVNULL,
    env: Mapping[str, str] | None = None,
    inherit: Mapping[str, socket.socket] | None = None,
    options: Sequence[str] = (),
) -> tuple[subprocess.Popen, dict[str, socket.socket]]:
    """Start `command` in the sandbox with one socket per channel.

    Returns the process and our end of each channel, keyed by its
    environment variable name. stdout is discarded; stderr defaults to
    discarded too, so the sandbox holds no readable host file. `inherit`
    names sockets of ours it gets as well: a listener already bound, which
    still takes connections from inside, where there is no network.
    `options` are further bwrap options, for tests' vulnerable builds.
    """
    ours: dict[str, socket.socket] = {}
    theirs: dict[str, socket.socket] = {}
    try:
        for channel in channels:
            ours[channel], theirs[channel] = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        fds = {channel: sock.fileno() for channel, sock in theirs.items()}
        fds |= {name: sock.fileno() for name, sock in (inherit or {}).items()}
        proc = subprocess.Popen(
            bwrap_argv(command, fds, ro_binds, env, options),
            pass_fds=tuple(fds.values()),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=stderr,
        )
    except BaseException:
        for sock in ours.values():
            sock.close()
        raise
    finally:
        for sock in theirs.values():
            sock.close()
    return proc, ours
