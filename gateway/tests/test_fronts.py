"""The gateway's side of its two sandboxed listeners (D33-C6, D33-C7, step 65), without starting them.

What a channel may carry, that a sandbox which isn't closed is refused, that the service's
port is answered by nothing in the gateway's own process, and the agents' byte relay.
The real sandboxes, and attacks from inside them, are in tests/process/test_confined_listeners.py.
"""

import inspect
import os
import socket
import ssl
import threading
import time

import pytest

from harness.portal_lab import make_cert
from purser import agent_front, fronts, portal, portal_web, service
from purser.broker_server import BrokerServer
from purser.in_sandbox import confinement, tls_context
from purser.wire import recv_frame


class FakePortal:
    def __init__(self):
        self.asked, self.hold = [], threading.Event()
        self.hold.set()

    def answer(self, op, token, item, text, person=None):
        self.asked.append((op, token, item, text, person))
        self.hold.wait(10)
        return 200, {}


@pytest.fixture
def web():
    a, b = socket.socketpair()
    front = fronts.PortalFront(FakePortal(), None, [])
    front.theirs, front.ours = b, a
    b.settimeout(5)
    yield front
    front.portal.hold.set()
    a.close(), b.close()


def message(**changes):
    return {"id": 1, "op": "/api/me", "token": "t", "item": "", "body": "", **changes}


def test_an_ordinary_request_is_answered_by_its_number(web):
    web._message(web.ours, message(id=7))
    assert recv_frame(web.theirs) == {"id": 7, "status": 200, "body": {}}
    assert web.portal.asked == [("/api/me", "t", "", "", None)]


@pytest.mark.parametrize("bad", [
    {"person": "matt"}, {"device": "d-1"}, {"id": True}, {"id": 0}, {"id": "1"}, {"id": 1 << 60}, {"op": "status"},
    {"op": "view"}, {"op": "/"}, {"op": ["/api/me"]}, {"token": None}, {"item": {}}, {"body": {"approve": True}},
    {"token": "x" * (portal_web.TOKEN_LIMIT + 1)}, {"item": "x" * (portal_web.ITEM_LIMIT + 1)},
    {"body": "x" * (portal_web.BODY_LIMIT + 1)}, {"body": "\u00e9" * (portal_web.BODY_LIMIT // 2 + 1)},
], ids=lambda bad: "-".join(f"{k}:{str(v)[:12]}" for k, v in bad.items()))
def test_a_message_that_isnt_one_of_the_requests_is_refused(web, bad):
    with pytest.raises(fronts.Hostile):
        web._message(web.ours, message(**bad))
    assert web.portal.asked == []


@pytest.mark.parametrize("missing", ["id", "op", "token", "item", "body"])
def test_every_field_is_needed(web, missing):
    msg = message()
    del msg[missing]
    with pytest.raises(fronts.Hostile):
        web._message(web.ours, msg)


def test_a_number_is_used_once_and_only_rises(web):
    web._message(web.ours, message(id=5))
    for rid in (5, 4):
        with pytest.raises(fronts.Hostile):
            web._message(web.ours, message(id=rid))


def test_requests_in_progress_are_bounded(web, monkeypatch):
    web.portal.hold.clear()
    take = web._progress.acquire
    monkeypatch.setattr(web._progress, "acquire", lambda timeout: take(timeout=0.05))
    for rid in range(1, portal_web.MAX_CONNECTIONS + 1):
        web._message(web.ours, message(id=rid))
    with pytest.raises(fronts.Hostile):
        web._message(web.ours, message(id=100))


def test_an_answer_that_fails_or_is_too_large_is_that_requests_alone(web):
    web.portal.answer = lambda *a: (200, {"x": "y" * (1 << 20)})
    web._message(web.ours, message(id=1))
    assert recv_frame(web.theirs) == {"id": 1, "status": 500, "body": {"error": "too_large"}}
    web.portal.answer = lambda *a: 1 / 0
    web._message(web.ours, message(id=2))
    assert recv_frame(web.theirs) == {"id": 2, "status": 500, "body": {"error": "failed"}}


def test_refused_sources_only_rise(web):
    web._message(web.ours, {"refused_sources": 3})
    assert web.refused_sources == 3
    for n in (3, 2, -1, True, "4", 1 << 60):
        with pytest.raises(fronts.Hostile):
            web._message(web.ours, {"refused_sources": n})


@pytest.mark.parametrize("bad", [{}, {"open": False}, {"open": 1}, {"open": True, "peer": "a1"}, {"ready": {}},
                                 {"refused_sources": True}])
def test_the_agents_channel_takes_only_a_new_connection(bad):
    asked = []
    front = fronts.AgentFront(None, "", "", [], asked.append)
    with pytest.raises(fronts.Hostile):
        front._message(None, bad)
    assert asked == []


def test_every_name_the_web_server_passes_on_is_one_the_gateway_answers():
    source = inspect.getsource(portal.Portal.answer) + inspect.getsource(portal.Portal.view)
    assert all(f'"{op}"' in source for op in portal_web.POSTS | portal_web.GET_VIEWS - {"/api/devices"})


# ---- the sandbox itself ----------------------------------------------------------------

def closed():
    real = confinement()
    return {"namespaces": {k: v + "x" for k, v in real["namespaces"].items()}, "root": ["app", "proc", "usr"]}


def test_a_sandbox_that_shares_anything_is_refused():
    front = fronts.AgentFront(None, "", "", [], None)
    front._check_confined({"ready": closed()})
    for kind, mine in confinement()["namespaces"].items():
        ready = closed()
        ready["namespaces"][kind] = mine
        with pytest.raises(fronts.Hostile, match=kind):
            front._check_confined({"ready": ready})
    with pytest.raises(fronts.Hostile, match="extra files"):
        front._check_confined({"ready": {**closed(), "root": ["app", "home"]}})
    for bad in ({}, {"ready": True}, {"open": True}, {"ready": closed(), "open": True}):
        with pytest.raises(fronts.Hostile):
            front._check_confined(bad)


def test_the_gateways_own_process_never_answers_the_services_port(tmp_path):
    listener = socket.create_server(("127.0.0.1", 0))
    server = BrokerServer(None, tmp_path, (), remote=True, listener=listener)
    try:
        with socket.create_connection(listener.getsockname(), 5) as stranger:
            stranger.settimeout(0.5)
            with pytest.raises(TimeoutError):
                stranger.recv(1)
    finally:
        server._shutdown()
    assert not any("front" in key or "sandbox" in key for key in service.CONFIG_KEYS)


# ---- the agents' relay -------------------------------------------------------------------

@pytest.fixture
def relayed(tmp_path):
    """An agent's end and the gateway's end of one relayed connection."""
    cert, key = make_cert(tmp_path)
    tls = tls_context(cert.read_text(), key.read_text())
    listener = socket.create_server(("127.0.0.1", 0))
    opened = []

    def connect(handshake=True, small=False):
        raw = socket.create_connection(listener.getsockname(), 5)
        conn, _ = listener.accept()
        if small:  # so what is held is the relay's doing, not the kernel's
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
            raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        ours, theirs = socket.socketpair()
        ours.settimeout(5)
        thread = threading.Thread(target=agent_front.relay, args=(conn, theirs, tls), daemon=True)
        thread.start()
        opened.extend([raw, ours])
        if not handshake:
            return raw, ours, thread
        context = ssl.create_default_context(cafile=str(cert))
        context.check_hostname = False
        agent = context.wrap_socket(raw)
        opened.append(agent)
        return agent, ours, thread
    yield connect
    for s in (*opened, listener):
        s.close()


def read_all(sock, n):
    out = bytearray()
    while len(out) < n:
        chunk = sock.recv(65536)
        assert chunk, len(out)
        out += chunk
    return bytes(out)


def test_bytes_go_both_ways_whole_and_in_order(relayed):
    agent, gateway, thread = relayed()
    up, down = os.urandom(3 << 20), os.urandom(3 << 20)
    threading.Thread(target=agent.sendall, args=(up,), daemon=True).start()
    assert read_all(gateway, len(up)) == up
    threading.Thread(target=gateway.sendall, args=(down,), daemon=True).start()
    assert read_all(agent, len(down)) == down
    assert thread.is_alive()


def test_a_whole_reply_is_taken_for_an_agent_that_reads_slowly(relayed):
    """So the gateway's own two seconds to send it aren't spent waiting for the agent."""
    agent, gateway, _ = relayed(small=True)
    gateway.settimeout(2)
    reply = os.urandom(1 << 20)
    gateway.sendall(reply)
    assert reply.startswith(read_all(agent, 1))  # what follows it comes whole: the test above


def test_the_last_bytes_arrive_when_the_gateway_closes(relayed):
    agent, gateway, thread = relayed()
    agent.sendall(b"ask")
    assert read_all(gateway, 3) == b"ask"  # its handshake is over at both ends: one still in it just ends
    gateway.sendall(b"last" * 50000)
    gateway.close()
    assert read_all(agent, 200000) == b"last" * 50000 and agent.recv(1) == b""
    thread.join(3)
    assert not thread.is_alive()


def test_a_reply_still_arrives_after_the_agent_stops_sending(relayed):
    raw, gateway, thread = relayed(handshake=False)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    agent = context.wrap_bio(incoming, outgoing)

    def until(step):
        while True:
            try:
                done = step()
            except ssl.SSLWantReadError:
                done = None
            raw.sendall(outgoing.read())
            if done is not None:
                return done
            incoming.write(raw.recv(65536))
    until(lambda: agent.do_handshake() or True)
    agent.write(b"ask")
    with pytest.raises(ssl.SSLWantReadError):
        agent.unwrap()  # its goodbye: it sends no more, and still reads
    raw.sendall(outgoing.read())
    assert read_all(gateway, 3) == b"ask" and gateway.recv(1) == b""
    gateway.sendall(b"answer")
    gateway.close()
    raw.settimeout(5)
    got = bytearray()
    while chunk := raw.recv(65536):
        got += chunk
    incoming.write(got)
    assert agent.read(100) == b"answer"
    thread.join(3)
    assert not thread.is_alive()


@pytest.mark.parametrize("handshake", [True, False], ids=["idle", "in the handshake"])
def test_either_end_closing_ends_it_at_once(relayed, handshake):
    agent, gateway, thread = relayed(handshake)
    gateway.sendall(b"challenge")
    time.sleep(0.1)
    gateway.close()
    thread.join(1)
    assert not thread.is_alive()
    agent, gateway, thread = relayed(handshake)
    agent.close()
    thread.join(1)
    assert not thread.is_alive() and gateway.recv(1) == b""


def test_a_handshake_has_two_seconds_in_all(relayed):
    agent, _, thread = relayed(False)
    began = time.monotonic()
    agent.sendall(b"\x16\x03\x01\x02\x00")
    while thread.is_alive() and time.monotonic() - began < 5:
        try:
            agent.sendall(b"\x01")
        except OSError:
            break
        time.sleep(0.1)
    thread.join(0.5)
    assert not thread.is_alive() and 1.5 < time.monotonic() - began < 3.5
