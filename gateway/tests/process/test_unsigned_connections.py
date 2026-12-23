"""Strangers can't keep agents out of a real service (step 62).

Anyone who can reach the remote listener can open connections. They hold a slot
only until the sign-in deadline, wherever they stall, and when the gateway is
full the one open longest without signing in makes room. Observed from outside:
which sockets stay open, whether an enrolled agent gets in, and the status counters.
"""
import base64
import json
import socket
import ssl
import struct
import time

import pytest

from test_service import Client, Running, enroll


@pytest.fixture
def service(tmp_path):
    running = []

    def start(vulns=(), **limits):
        state = tmp_path / "service"
        state.mkdir(parents=True)
        (state / "service.json").write_text(json.dumps({"locker": "file", "limits": limits, "settle_seconds": 0,
                                                        "health_seconds": 0}))
        s = Running(state, vulns).start()
        running.append(s)
        s.ok("store.create", object="obj-notes", data=base64.b64encode(b"notes").decode())
        root = s.ok("root.issue", holder="matt", ops=["read", "derive"], objects=["obj-notes"], expires_in=600)["grant"]
        inv = s.ok("root.invite", grant=root, name="a1", ops=["read"], objects=["obj-notes"], expires_in=300)
        s.identity = enroll(s.gateway, code=inv["code"], fingerprint=inv["certificate_sha256"])
        return s

    yield start
    for s in running:
        s.stop()


def stranger(address, tls=True):
    host, port = address.split(":")
    sock = socket.create_connection((host, int(port)), timeout=5)
    if tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        sock = context.wrap_socket(sock)
        (length,) = struct.unpack(">I", sock.recv(4))
        sock.recv(length)  # the challenge, which it never answers
    return sock


def is_open(sock) -> bool:
    sock.settimeout(0.05)
    try:
        return sock.recv(1) != b""
    except (socket.timeout, ssl.SSLWantReadError):
        return True
    except OSError:
        return False


@pytest.mark.realtime
@pytest.mark.parametrize("vulns", [(), ("unsigned_forever",)], ids=["real", "unsigned_forever"])
def test_a_connection_must_sign_in_by_the_deadline(service, vulns):
    s = service(vulns, sign_in_seconds=3)
    with Client.remote(s.identity) as agent:
        assert agent.read("obj-notes").data == b"notes"
        silent, trickler = stranger(s.gateway), stranger(s.gateway)
        trickler.sendall(struct.pack(">I", 1000))  # a frame of 1000 bytes, one at a time
        started = time.monotonic()
        while time.monotonic() - started < 4.5:  # each byte inside the 2 s allowed between them
            try:
                trickler.sendall(b" ")
            except OSError:
                break
            time.sleep(0.25)
        assert is_open(silent) is is_open(trickler) is bool(vulns)
        assert s.ok("status")["dropped_unsigned"] == (0 if vulns else 2)
        assert agent.read("obj-notes").data == b"notes"  # signed in: it may idle as long as it likes
        silent.close(), trickler.close()


@pytest.mark.parametrize("vulns", [(), ("unsigned_keep_slots",)], ids=["real", "unsigned_keep_slots"])
def test_strangers_filling_the_gateway_dont_keep_an_agent_out(service, vulns):
    s = service(vulns, connections=4, sign_in_seconds=60)
    held = [stranger(s.gateway, tls=i % 2 == 0) for i in range(4)]  # some never even finish TLS
    time.sleep(0.3)
    with Client.remote(s.identity) as agent:
        if vulns:
            with pytest.raises(Exception):
                agent.read("obj-notes")
        else:
            assert agent.read("obj-notes").data == b"notes"
            assert [is_open(h) for h in held] == [False, True, True, True]  # only the oldest made room
            assert s.ok("status")["dropped_unsigned"] == 1
            held.append(stranger(s.gateway, tls=False))
            time.sleep(0.2)
            assert not is_open(held[1]) and agent.read("obj-notes").data == b"notes"  # never a signed-in one
    for h in held:
        h.close()


def test_signed_in_agents_are_never_dropped_for_a_newcomer(service):
    s = service(connections=2, connections_per_peer=2)
    with Client.remote(s.identity) as one, Client.remote(s.identity) as two:
        assert one.read("obj-notes").data == two.read("obj-notes").data == b"notes"
        late = stranger(s.gateway, tls=False)
        time.sleep(0.3)
        assert not is_open(late)
        assert s.ok("status")["refused_connections"] == 1 and s.ok("status")["dropped_unsigned"] == 0
        assert one.read("obj-notes").data == two.read("obj-notes").data == b"notes"


def test_the_deadline_covers_an_unfinished_handshake(service):
    """Bytes that keep a handshake alive don't extend it: it has 2 seconds in all."""
    s = service()
    sock = stranger(s.gateway, tls=False)
    sock.sendall(b"\x16\x03\x01\x02\x00")  # a TLS record of 512 bytes, one at a time
    started = time.monotonic()
    while time.monotonic() - started < 5:
        try:
            sock.sendall(b"\x01")
            time.sleep(0.1)
        except OSError:
            break
    assert time.monotonic() - started < 4
    assert not any(e.get("op") == "connect" for e in s.journal())  # counted, never journaled
