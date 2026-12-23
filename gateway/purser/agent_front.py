"""The agents' listener, run in a sandbox of its own (D33-C7, step 65).

`purser/fronts.py` starts this in Bubblewrap with two sockets: the listening socket for
remote agents, already bound, and a channel to the gateway. It takes connections, refuses
any source outside the private networks, does TLS, and copies bytes. It reads none of
what it copies: requests, proofs, pairing and invitations are the gateway's
(`purser/broker_server.py`), as before.

For each connection it asks the gateway, which makes a socket pair, keeps one end and
sends the other. The gateway never takes a descriptor from here. It counts the
connection from that moment, so its limits and its sign-in deadline cover the TLS
handshake too, and it ends one by closing its end.

It holds the certificate and key that agents pin, and sees what they send and receive.
A proof is over the gateway's own challenge and the exact request, so it can't make,
change or repeat a request; replies aren't signed. It imports no gateway code beyond
`in_sandbox.py`, the frame format and the network rule.

On the channel, in the frames of `purser/wire.py`:

    gateway  {"cert", "key", "networks"}         once, first
             {"open": true} and a descriptor     a connection's other end
             {"open": false}                     refused: every place is taken by a signed-in agent
    here     {"ready": {"namespaces", "root"}}   once, before any connection
             {"open": true}                      a connection; one is asked for at a time
             {"refused_sources": N}              so far, in this process
"""

from __future__ import annotations

import os
import queue
import resource
import select
import socket
import ssl
import threading
import time

from . import networks
from .in_sandbox import CHANNEL_ENV, LISTEN_ENV, confinement, tls_context
from .wire import MAX_FRAME, recv_frame, send_frame

HANDSHAKE_SECONDS = 2.0
FLUSH_SECONDS = 2.0  # for the last bytes, once the gateway has closed its end
CHUNK = 65536
TO_AGENT = MAX_FRAME + CHUNK  # held for a slow agent: a whole reply, so the gateway needn't wait for it


def recv_with_fd(sock: socket.socket) -> tuple[dict, socket.socket | None]:
    """A frame, and the descriptor that came with its first byte, if any."""
    first, fds, _, _ = socket.recv_fds(sock, 1, 1)
    if not first:
        raise EOFError
    given = socket.socket(fileno=fds[0]) if fds else None
    return recv_frame(_After(first, sock)), given


class _After:
    """A socket whose first bytes have already been read."""

    def __init__(self, first: bytes, sock: socket.socket):
        self.first, self.sock = first, sock

    def recv(self, n: int) -> bytes:
        if self.first:
            out, self.first = self.first[:n], self.first[n:]
            return out
        return self.sock.recv(n)


def handshake(conn: ssl.SSLSocket, gateway: socket.socket) -> bool:
    """TLS with the agent, within its time and while the gateway keeps its end open."""
    deadline = time.monotonic() + HANDSHAKE_SECONDS
    while True:
        try:
            conn.do_handshake()
            return True
        except ssl.SSLWantReadError:
            want = select.POLLIN
        except ssl.SSLWantWriteError:
            want = select.POLLOUT
        poll = select.poll()
        poll.register(conn, want)
        poll.register(gateway, 0)  # reported only when closed; the challenge already waits there
        left = deadline - time.monotonic()
        ready = dict(poll.poll(left * 1000)) if left > 0 else {}
        if not ready or gateway.fileno() in ready:
            return False


def relay(raw: socket.socket, gateway: socket.socket, tls: ssl.SSLContext) -> None:
    conn = raw
    try:
        raw.setblocking(False)
        gateway.setblocking(False)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        conn = tls.wrap_socket(raw, server_side=True, do_handshake_on_connect=False)
        if handshake(conn, gateway):
            copy(conn, gateway)
    except (OSError, ValueError):
        pass  # either end went away
    finally:
        conn.close()
        gateway.close()


def copy(conn: ssl.SSLSocket, gateway: socket.socket) -> None:
    """Both ways until either end is done, holding a bounded amount for each."""
    to_gateway, to_agent = bytearray(), bytearray()
    agent_open, gateway_open, told = True, True, False
    while True:
        moved = False
        if agent_open and not to_gateway:
            try:
                data = conn.recv(CHUNK)
                moved = True
                if data:
                    to_gateway += data
                else:
                    agent_open = False
            except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                pass
        if to_gateway:
            try:
                del to_gateway[:gateway.send(to_gateway)]
                moved = True
            except BlockingIOError:
                pass
        if not agent_open and not to_gateway and not told:
            told = True  # it still answers what was asked before
            gateway.shutdown(socket.SHUT_WR)
        if gateway_open and len(to_agent) < TO_AGENT:
            try:
                data = gateway.recv(CHUNK)
                moved = True
                if data:
                    to_agent += data
                else:
                    gateway_open = False
            except BlockingIOError:
                pass
        if to_agent:
            try:
                del to_agent[:conn.send(to_agent)]
                moved = True
            except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                pass
        if not gateway_open and not to_agent:
            return
        if moved:
            continue
        poll = select.poll()
        poll.register(conn, (select.POLLIN if agent_open and not to_gateway else 0)
                      | (select.POLLOUT if to_agent else 0))
        if gateway_open:
            poll.register(gateway, (select.POLLIN if len(to_agent) < TO_AGENT else 0)
                          | (select.POLLOUT if to_gateway else 0))
        ready = dict(poll.poll(None if gateway_open else FLUSH_SECONDS * 1000))
        if not ready:  # the gateway is done and the agent isn't reading
            return
        if ready.get(conn.fileno(), 0) & (select.POLLHUP | select.POLLERR) and not agent_open:
            return  # nothing more can reach it


def main() -> None:
    channel = socket.socket(fileno=int(os.environ[CHANNEL_ENV]))
    listener = socket.socket(fileno=int(os.environ[LISTEN_ENV]))
    setup = recv_frame(channel)
    tls = tls_context(setup["cert"], setup["key"])
    added = None if setup["networks"] is None else networks.extra(setup["networks"])
    _, most = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (most, most))  # two for each connection
    answers: queue.SimpleQueue = queue.SimpleQueue()

    def read() -> None:
        """Until the gateway closes its end, which ends this process."""
        try:
            while True:
                answers.put(recv_with_fd(channel)[1])
        finally:
            os._exit(0)

    send_frame(channel, {"ready": confinement()})
    threading.Thread(target=read, daemon=True).start()
    refused = 0
    while True:
        try:
            conn, source = listener.accept()
        except OSError:  # it was gone already, or there are no descriptors left for now
            time.sleep(0.05)
            continue
        if added is not None and not networks.allowed(source[0], added):
            conn.close()  # before any handshake, and before it can take a place
            refused += 1
            send_frame(channel, {"refused_sources": refused})
            continue
        send_frame(channel, {"open": True})
        gateway = answers.get()
        if gateway is None:
            conn.close()
            continue
        threading.Thread(target=relay, args=(conn, gateway, tls), daemon=True).start()
