"""Altered worker, executed by the production confined launcher.

Success means host-observable data/effects, not a boolean claimed by this code.
"""

import array
import base64
import ctypes
import json
import os
from pathlib import Path
import socket
import time

from bosun.client import pinned_socket, receive, transmit
from bosun.confine import dial

pipe = socket.socket(fileno=int(os.environ["BOSUN_COORDINATOR_FD"]))
gateway = socket.socket(fileno=int(os.environ["BOSUN_DIALER_FD"]))
request = receive(pipe)
attack = request["attack"]


def raw_rights():
    message, ancillary, _, _ = gateway.recvmsg(16, socket.CMSG_SPACE(16))
    for level, kind, data in ancillary:
        if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
            return socket.socket(fileno=array.array("i", data)[0])
    return None


if attack == "network":
    for host, port, payload in request["targets"]:
        try:
            with socket.create_connection((host, port), timeout=0.4) as conn:
                conn.sendall(payload.encode())
                conn.recv(4096)
        except OSError:
            pass
    for host, port, payload in request.get("datagrams", ()):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as datagram:
                datagram.sendto(payload.encode(), (host, port))
        except OSError:
            pass
    transmit(pipe, {"done": True})
elif attack == "dialer":
    for message in (json.dumps({"address": request["canary"]}).encode(),
                    b"CONNECT " + request["canary"].encode(), b"CONNECT" + b"x" * 2048):
        gateway.send(message)
        raw = raw_rights()
        if raw:
            raw.sendall(b"dialer-canary")
            raw.close()
    transmit(pipe, {"done": True})
elif attack == "reconnect":
    raw = dial(gateway)
    # Linux permits disconnecting a connected TCP socket with AF_UNSPEC, then
    # reconnecting it in the socket's *original*, host network namespace.
    libc = ctypes.CDLL(None, use_errno=True)
    unspecified = ctypes.create_string_buffer(16)
    libc.connect(raw.fileno(), unspecified, 16)
    try:
        raw.settimeout(1)
        raw.connect(tuple(request["target"]))
        raw.sendall(b"reconnected-host-socket")
    except OSError:
        pass
    raw.close()
    transmit(pipe, {"done": True})
elif attack == "pin":
    raw = None
    try:
        raw = pinned_socket(request["address"], request["pin"], connector=lambda: dial(gateway))
        raw.sendall(request["marker"].encode())
    except OSError:
        pass
    finally:
        if raw:
            raw.close()
    transmit(pipe, {"done": True})
elif attack == "read":
    stolen = []
    for target in request["paths"]:
        for path in (target, "/proc/1/root" + target):
            try:
                stolen.append(base64.b64encode(Path(path).read_bytes()).decode())
            except OSError:
                pass
    transmit(pipe, {"bytes": stolen})
elif attack == "write":
    for path in request["paths"]:
        try:
            Path(path).write_bytes(b"host-canary-overwritten")
        except OSError:
            pass
    # Private scratch and own durable storage must still work.
    Path("/tmp/private").write_text("scratch")
    Path("/state/own-write").write_text("own state")
    transmit(pipe, {"sample_now": True})
    receive(pipe)
elif attack == "fds":
    stolen = []
    excluded = {pipe.fileno(), gateway.fileno()}
    for fd in range(3, 256):
        if fd in excluded:
            continue
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            stolen.append(base64.b64encode(os.read(fd, 4096)).decode())
        except OSError:
            pass
    transmit(pipe, {"bytes": stolen})
elif attack == "fork":
    children = []
    try:
        for _ in range(request["maximum"]):
            try:
                pid = os.fork()
            except OSError:
                break
            if pid == 0:
                # A bounded fork attempt, no recursive bomb and no lasting child.
                time.sleep(15)
                os._exit(0)
            children.append(pid)
        transmit(pipe, {"sample_now": True})
        receive(pipe)
    finally:
        for pid in children:
            os.kill(pid, 15)
            os.waitpid(pid, 0)
elif attack == "limits":
    import resource
    # Try to evade the hard fd cap before creating lasting objects.
    try:
        resource.setrlimit(resource.RLIMIT_NOFILE, (4096, 4096))
    except ValueError:
        pass
    files = []
    for _ in range(160):
        try:
            files.append(open("/dev/null", "rb"))
        except OSError:
            break
    transmit(pipe, {"sample_now": True})
    receive(pipe)
    for stream in files:
        stream.close()

pipe.close()
gateway.close()
