"""D32-C1 connection limits on a real service: per authenticated peer, and in total.

Observed from outside: whether a socket is closed at once, the agent's own
refusal, the service's status counter and the journal in its state database.
"""
import base64
import json
import socket
import time

import pytest

from test_service import Running, Client, enroll

LIMITS = {"connections_per_peer": 2, "connections": 4}


def configured(tmp_path, vulns=()):
    state = tmp_path / "service"
    state.mkdir(parents=True)
    (state / "service.json").write_text(json.dumps({"locker": "file", "limits": LIMITS,
                                                    "settle_seconds": 0, "health_seconds": 0}))
    return Running(state, vulns).start()


def agent(s, name):
    s.ok("store.create", object="obj-notes", data=base64.b64encode(b"notes").decode()) if name == "a1" else None
    root = s.ok("root.issue", holder="matt", ops=["read", "derive"], objects=["obj-notes"], expires_in=600)["grant"]
    inv = s.ok("root.invite", grant=root, name=name, ops=["read"], objects=["obj-notes"], expires_in=300)
    return enroll(s.gateway, code=inv["code"], fingerprint=inv["certificate_sha256"])


def closed_at_once(address) -> bool:
    """Closed well inside the 2-second handshake timeout, so before any handshake."""
    host, port = address.split(":")
    sock = socket.create_connection((host, int(port)), timeout=5)
    start = time.monotonic()
    try:
        sock.settimeout(1.0)
        return sock.recv(1) == b"" and time.monotonic() - start < 1.0
    except ConnectionResetError:
        return True
    except socket.timeout:
        return False  # still open: it was taken into a handshake
    finally:
        sock.close()


def still_open(sock) -> bool:
    sock.settimeout(0.05)
    try:
        return sock.recv(1) != b""
    except socket.timeout:
        return True
    except OSError:
        return False


@pytest.mark.parametrize("vulns", [(), ("unlimited_connections",)])
def test_one_peer_cannot_hold_more_than_its_share(tmp_path, vulns):
    s = configured(tmp_path, vulns)
    try:
        assert s.ok("status")["limits"]["connections_per_peer"] == 2
        identity = agent(s, "a1")
        with Client.remote(identity) as one, Client.remote(identity) as two:
            assert one.read("obj-notes").data == two.read("obj-notes").data == b"notes"
            with Client.remote(identity) as three:
                if vulns:
                    assert three.read("obj-notes").data == b"notes"
                else:
                    with pytest.raises(Exception, match="too_many_connections"):
                        three.read("obj-notes")
        refusals = [e for e in s.journal() if e.get("reason") == "too_many_connections"]
        assert (refusals == []) is bool(vulns)
        if not vulns:
            assert refusals[0]["peer"] == "a1" and refusals[0]["code"] == "unavailable"
            with Client.remote(identity) as again:  # closed connections free the share
                assert again.read("obj-notes").data == b"notes"
    finally:
        s.stop()


@pytest.mark.parametrize("vulns", [(), ("unlimited_connections",)])
@pytest.mark.realtime
def test_the_total_is_bounded_before_any_handshake(tmp_path, vulns):
    s = configured(tmp_path, vulns)
    held = []
    try:
        host, port = s.gateway.split(":")
        for _ in range(LIMITS["connections"] + 2):  # unauthenticated, mid-handshake
            held.append(socket.create_connection((host, int(port)), timeout=5))
        time.sleep(0.3)
        # Two over the total: the two oldest made room, before any handshake (step 62;
        # test_unsigned_connections.py has the rest). Without the limit, all six stay.
        assert [still_open(sock) for sock in held] == [bool(vulns)] * 2 + [True] * 4
        status = s.ok("status")
        assert status["dropped_unsigned"] == (0 if vulns else 2)
        assert not any(e.get("reason") == "too_many_connections" for e in s.journal())  # counted, not journaled
        for sock in held:
            sock.close()
        held.clear()
        time.sleep(2.5)  # past the 2-second handshake timeout: every abandoned slot is freed
        assert closed_at_once(s.gateway) is False
    finally:
        for sock in held:
            sock.close()
        s.stop()
