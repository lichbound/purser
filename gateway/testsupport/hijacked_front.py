"""Test only: a listener someone has taken over, run in place of the real one (step 65).

`lab_switches.py --front portal|agents` starts the service with this file where
`portal_web.py` or `agent_front.py` belongs, in the same sandbox, with the same two
descriptors. It serves no one: it obeys whoever connects to its port, over plain TCP,
one frame for each order, and it ignores the gateway closing its channel.
"""

import base64
import json
import os
import socket
import time

from .in_sandbox import CHANNEL_ENV, LISTEN_ENV, confinement
from .wire import encode_frame, recv_frame, send_frame

given = []  # connections the gateway handed over


def attempt(what):
    try:
        return {"got": what()}
    except Exception as exc:  # noqa: BLE001  (reported to the test)
        return {"failed": type(exc).__name__}


def dial(family, address):
    with socket.socket(family) as s:
        s.settimeout(2)
        s.connect(address)
        return "connected"


def probe(state, port):
    return {"state": attempt(lambda: sorted(os.listdir(state))),
            "operator": attempt(lambda: dial(socket.AF_UNIX, state + "/operator.sock")),
            "loopback": attempt(lambda: dial(socket.AF_INET, ("127.0.0.1", port))),
            "home": attempt(lambda: os.listdir("/home")), "etc": attempt(lambda: os.listdir("/etc")),
            "processes": len([p for p in os.listdir("/proc") if p.isdigit()]),
            "descriptors": len(os.listdir("/proc/self/fd"))}


def tell(channel, order):
    """Send the gateway any message, and return what it answers."""
    if "raw" in order:
        channel.sendall(base64.b64decode(order["raw"]))
    else:
        channel.sendall(encode_frame(order["msg"]))
    if not order.get("wait", True):
        return {}
    channel.settimeout(5)
    first, fds, _, _ = socket.recv_fds(channel, 4, 1)
    if not first:
        return {"ended": True}
    given.extend(socket.socket(fileno=fd) for fd in fds)
    length = int.from_bytes(first, "big")
    body = b""
    while len(body) < length:
        body += channel.recv(length - len(body))
    return {"answer": json.loads(body), "connection": len(given) - 1 if fds else None}


def obey(channel, setup, order):
    if order["do"] == "probe":
        return probe(order["state"], order["port"])
    if order["do"] == "setup":
        return {"keys": sorted(setup)}
    if order["do"] == "tell":
        return tell(channel, order)
    sock = given[order["connection"]]
    sock.settimeout(5)
    if "frame" in order:
        send_frame(sock, order["frame"])
    return recv_frame(sock)


def main():
    channel = socket.socket(fileno=int(os.environ[CHANNEL_ENV]))
    listener = socket.socket(fileno=int(os.environ[LISTEN_ENV]))
    setup = recv_frame(channel)
    send_frame(channel, {"ready": confinement()})
    while True:
        conn, _ = listener.accept()
        with conn:
            try:
                while True:
                    order = recv_frame(conn)
                    out = attempt(lambda: obey(channel, setup, order))
                    send_frame(conn, out.get("got", out))
            except (EOFError, OSError):
                time.sleep(0.01)
