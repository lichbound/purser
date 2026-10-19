"""Linux worker boundary. This module is independent of Purser's launcher.

The trusted parent resolves one gateway and passes connected TCP descriptors,
never TLS plaintext. No worker-controlled address enters the normal dialer.
"""

from __future__ import annotations

import array
from dataclasses import dataclass
import errno
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import warnings

VULNERABILITIES = frozenset({"shared_network", "open_dialer", "shared_state",
    "coordinator_visible", "home_visible", "writable_root", "leaked_fds", "no_limits",
    "reconnect_socket"})
DIALER_ENV = "BOSUN_DIALER_FD"
CHANNEL_ENV = "BOSUN_COORDINATOR_FD"


@dataclass(frozen=True)
class Limits:
    processes: int = 64
    files: int = 128
    address_space: int = 2 * 1024**3
    cpu_seconds: int = 120


def require_confinement():
    if sys.platform != "linux":
        raise RuntimeError("Local confinement requires Linux and bubblewrap; --unconfined "
                           "explicitly permits workers to access this host.")
    executable = shutil.which("bwrap")
    if executable is None:
        raise RuntimeError("bubblewrap is required: sudo apt-get install bubblewrap. "
                           "There is no automatic unconfined fallback.")
    return executable


def dial(channel):
    """Acquire a raw connection. The worker does TLS/pinning/signatures itself."""
    channel.send(b"CONNECT")
    message, ancillary, flags, _ = channel.recvmsg(16, socket.CMSG_SPACE(16), socket.MSG_CMSG_CLOEXEC)
    descriptors = []
    for level, kind, data in ancillary:
        if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
            items = array.array("i")
            items.frombytes(data[:len(data) - len(data) % items.itemsize])
            descriptors.extend(items)
    if message != b"OK" or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or len(descriptors) != 1:
        for fd in descriptors:
            os.close(fd)
        raise ConnectionError("fixed gateway dialer refused connection")
    return socket.socket(fileno=descriptors[0])


class Dialer:
    def __init__(self, channel, address, *, vulnerabilities=()):
        self.channel = channel
        host, port = address.rsplit(":", 1)
        # Resolve once in trusted launch configuration, outside worker control.
        self.destination = socket.getaddrinfo(host, int(port), type=socket.SOCK_STREAM)[0]
        self.vulnerabilities = set(vulnerabilities)
        self.stopped = threading.Event()
        self.thread = threading.Thread(target=self.serve, name="bosun-fixed-dialer", daemon=True)
        self.thread.start()

    def serve(self):
        self.channel.settimeout(0.25)
        connections = 0
        try:
            while not self.stopped.is_set():
                try:
                    request, _, flags, _ = self.channel.recvmsg(1024)
                except socket.timeout:
                    continue
                if not request:
                    return
                raw = None
                try:
                    destination = self.destination
                    if request != b"CONNECT" or flags:
                        if "open_dialer" not in self.vulnerabilities or flags:
                            raise ValueError("dial requests contain no destination")
                        host, port = json.loads(request)["address"].rsplit(":", 1)
                        destination = socket.getaddrinfo(host, int(port), type=socket.SOCK_STREAM)[0]
                    if connections >= 128:
                        raise ValueError("connection allowance exhausted")
                    connections += 1
                    family, kind, protocol, _, target = destination
                    raw = socket.socket(family, kind, protocol)
                    raw.settimeout(15)
                    raw.connect(target)
                    self.channel.sendmsg([b"OK"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                                   array.array("i", [raw.fileno()]))])
                except (OSError, ValueError, KeyError, TypeError):
                    self.channel.send(b"NO")
                finally:
                    if raw is not None:
                        raw.close()
        except OSError:
            pass  # Worker exit or explicit launcher cleanup closes the channel.

    def close(self):
        self.stopped.set()
        self.channel.close()
        self.thread.join(timeout=16)


def seccomp_program():
    """Deny reconnecting host-netns sockets, including through io_uring.

    A connected SCM_RIGHTS socket still belongs to the host netns: connect with
    AF_UNSPEC followed by another connect can otherwise bypass --unshare-net.
    Fail closed for unsupported/compat syscall architectures.
    """
    machine = platform.machine()
    if machine == "x86_64":
        arch, denied = 0xC000003E, (42, 425, 426, 427)
    elif machine in {"aarch64", "arm64"}:
        arch, denied = 0xC00000B7, (203, 425, 426, 427)
    else:
        raise RuntimeError("Bosun's socket filter supports Linux x86_64 and aarch64 only")
    instructions = [(0x20, 0, 0, 4), (0x15, 1, 0, arch), (0x06, 0, 0, 0x80000000),
                    (0x20, 0, 0, 0)]
    if machine == "x86_64":
        instructions += [(0x45, 0, 1, 0x40000000), (0x06, 0, 0, 0x80000000)]
    for number in denied:
        instructions += [(0x15, 0, 1, number), (0x06, 0, 0, 0x00050000 | errno.EPERM)]
    instructions += [(0x06, 0, 0, 0x7FFF0000)]
    return b"".join(struct.pack("HBBI", *instruction) for instruction in instructions)


def spawn(command, state_directory, address, coordinator_fd, *, env=None, unconfined=False,
          vulnerabilities=(), control_paths=None, extra_fds=(), code_binds=(), limits=Limits()):
    """Launch worker code; vulnerable controls are lab-only, never CLI options.

    Return (Popen, Dialer). Only the worker's state directory is host-writable.
    code_binds supplies read-only attack code in tests, never runtime state.
    """
    vulnerabilities = set(vulnerabilities)
    if vulnerabilities - VULNERABILITIES:
        raise ValueError("unknown confinement vulnerable control")
    if unconfined and vulnerabilities:
        raise ValueError("controls require the real confined launcher")
    executable = None if unconfined else require_confinement()
    state = Path(state_directory).absolute()
    package = Path(__file__).resolve().parent
    if state != state.resolve() or state in package.parents or state == package:
        raise ValueError("worker state must be a separate directory without symlink parents")
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not state.is_dir():
        raise ValueError("worker state is not a directory")
    environment = {"PATH": "/usr/bin:/usr/local/bin", "LANG": "C.UTF-8",
                   "PYTHONDONTWRITEBYTECODE": "1", **(env or {})}
    environment[CHANNEL_ENV] = str(coordinator_fd)
    environment["BOSUN_LIMITS"] = json.dumps(limits.__dict__)
    environment["BOSUN_NO_LIMITS"] = "1" if "no_limits" in vulnerabilities else "0"
    preserved = [coordinator_fd]
    dialer = None
    ours = theirs = policy = None
    try:
        if unconfined:
            warnings.warn("UNCONFINED LOCAL WORKER: host files and network are accessible", RuntimeWarning)
            argv = list(command)
            environment.pop("BOSUN_LIMITS")
            environment.pop("BOSUN_NO_LIMITS")
        else:
            ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            dialer = Dialer(ours, address, vulnerabilities=vulnerabilities)
            environment[DIALER_ENV] = str(theirs.fileno())
            environment["PYTHONPATH"] = "/opt/bosun"
            preserved.append(theirs.fileno())
            argv = [executable, "--unshare-all", "--die-with-parent", "--new-session",
                    "--cap-drop", "ALL", "--ro-bind", "/usr", "/usr",
                    "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib",
                    "--symlink", "usr/lib64", "/lib64", "--proc", "/proc", "--dev", "/dev",
                    "--tmpfs", "/tmp", "--ro-bind", str(package), "/opt/bosun/bosun",
                    "--bind", str(state), "/state", "--chdir", "/tmp"]
            # Non-/usr virtualenvs need their runtime, never their enclosing home.
            for prefix in dict.fromkeys((sys.base_prefix, sys.prefix)):
                runtime = Path(prefix).resolve()
                if not runtime.is_relative_to("/usr"):
                    if runtime == Path.home() or runtime == Path("/"):
                        raise ValueError("Python runtime would expose home/root")
                    argv += ["--ro-bind", str(runtime), str(runtime)]
            for source, destination in code_binds:
                argv += ["--ro-bind", str(source), str(destination)]
            for control, path in (control_paths or {}).items():
                if control not in {"shared_state", "coordinator_visible", "home_visible", "writable_root"}:
                    raise ValueError("invalid exposed control path")
                if control in vulnerabilities:
                    argv += ["--bind" if control == "writable_root" else "--ro-bind", str(path), str(path)]
            if "shared_network" in vulnerabilities:
                argv += ["--share-net"]
            else:
                if "reconnect_socket" not in vulnerabilities:
                    policy = tempfile.TemporaryFile()
                    policy.write(seccomp_program())
                    policy.seek(0)
                    preserved.append(policy.fileno())
                    argv += ["--seccomp", str(policy.fileno())]
            if "leaked_fds" in vulnerabilities:
                preserved += list(extra_fds)
            environment["BOSUN_ALLOWED_FDS"] = json.dumps(
                [coordinator_fd, theirs.fileno()] + (list(extra_fds) if "leaked_fds" in vulnerabilities else []))
            # Popen supplies ONLY this allowlisted environment. In particular,
            # bootstrap invitations must never appear in bwrap --setenv argv.
            argv += ["--remount-ro", "/", "--", sys.executable, "-m", "bosun.confine", "--enter", *command]
        process = subprocess.Popen(argv, env=environment, close_fds=True, pass_fds=tuple(preserved),
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            cwd=package.parent)
        return process, dialer
    except BaseException:
        if dialer:
            dialer.close()
        elif ours:
            ours.close()
        raise
    finally:
        if theirs:
            theirs.close()
        if policy:
            policy.close()


def enter(command):
    """Trusted startup check, before any worker code or private key is loaded."""
    import resource
    expected = set(json.loads(os.environ.pop("BOSUN_ALLOWED_FDS"))) | {0, 1, 2}
    # listdir's transient directory descriptor is already closed on return.
    actual = set()
    for name in os.listdir("/proc/self/fd"):
        fd = int(name)
        try:
            os.fstat(fd)
            actual.add(fd)
        except OSError:
            pass
    if actual != expected:
        raise RuntimeError(f"unexpected worker descriptors: {actual ^ expected}")
    for fd in (0, 1, 2):
        if os.readlink(f"/proc/self/fd/{fd}") != "/dev/null":
            raise RuntimeError("worker standard streams must be /dev/null")
    values = Limits(**json.loads(os.environ.pop("BOSUN_LIMITS")))
    if os.environ.pop("BOSUN_NO_LIMITS") != "1":
        for kind, bound in ((resource.RLIMIT_NPROC, values.processes),
                            (resource.RLIMIT_NOFILE, values.files),
                            (resource.RLIMIT_AS, values.address_space),
                            (resource.RLIMIT_CPU, values.cpu_seconds), (resource.RLIMIT_CORE, 0)):
            resource.setrlimit(kind, (bound, bound))
    os.execv(command[0], command)


if __name__ == "__main__":
    if len(sys.argv) < 3 or sys.argv[1] != "--enter":
        raise SystemExit("confine is a launcher helper, not a worker command")
    enter(sys.argv[2:])
