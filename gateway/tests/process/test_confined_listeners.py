"""The portal's web server and the agents' listener, each in its own sandbox (D33-C6, D33-C7, step 65).

What someone who took over either one could do is tried from inside the real sandbox:
`testsupport/hijacked_front.py` runs where the listener's own program belongs, holds what
it would hold, and does what a test tells it to. Results are observed from outside: what
the attacker gets back, the operator socket, the state database and the processes left.
"""

import base64
import json
import os
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from harness.portal_lab import Browser
from purser.remote import signed_message
from purser.wire import recv_frame, send_frame
from test_portal_service import with_portal
from test_root_requests_service import pair
from test_service import GATEWAY, Client, Running, enroll

FRONTS = ["portal", "agents"]


class Taken(Running):
    """A service one of whose listeners is the attacker's."""

    def __init__(self, state, front, vulns=(), env=None):
        super().__init__(state, vulns)
        self.front, self.env = front, env

    def start(self):
        front = ["--front", self.front] if self.front else []
        self.proc = subprocess.Popen(
            [sys.executable, str(GATEWAY / "testsupport" / "lab_switches.py"), "--vulns", ",".join(self.vulns), *front,
             "purser.service", "--state", str(self.state), "--remote-host", "127.0.0.1", "--remote-port", "0"],
            cwd=GATEWAY, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=self.env)
        self._wait_ready()
        return self

    def port(self, front=None):
        status = self.ok("status")
        return status["portal"]["port"] if (front or self.front) == "portal" else int(status["remote"].split(":")[1])

    def listener(self, front=None):
        return self.ok("status")["listeners"][front or self.front]

    def order(self, conn, **order):
        send_frame(conn, order)
        try:
            return recv_frame(conn)
        except (EOFError, ConnectionResetError):  # stopped before it could say its channel had ended
            return {"ended": True}

    def attacker(self):
        return socket.create_connection(("127.0.0.1", self.port()), 10)

    def settled(self, wanted, front=None, seconds=20):
        deadline = time.monotonic() + seconds
        while not wanted(now := self.listener(front)):
            assert time.monotonic() < deadline, now
            time.sleep(0.05)
        return now


@pytest.fixture
def start(tmp_path):
    """A service with a portal and one enrolled agent, `a1`, that may read `obj-notes`; then, taken over."""
    running = []
    state = tmp_path / "service"
    cafile = with_portal(state)
    config = json.loads((state / "service.json").read_text())
    config["root_request_caps"] = None  # interim roots, for a short setup
    (state / "service.json").write_text(json.dumps(config))

    def go(front=None, vulns=(), env=None, agent=True):
        if agent:
            s = Running(state).start()
            s.ok("store.create", object="obj-notes", data=base64.b64encode(b"notes").decode())
            root = s.ok("root.issue", holder="matt", ops=["read", "derive"], objects=["obj-notes"],
                        expires_in=600)["grant"]
            inv = s.ok("root.invite", grant=root, name="a1", ops=["read"], objects=["obj-notes"], expires_in=300)
            go.identity = enroll(s.gateway, code=inv["code"], fingerprint=inv["certificate_sha256"])
            s.stop()
        s = Taken(state, front, vulns, env).start()
        s.cafile = cafile
        running.append(s)
        return s
    yield go
    for s in running:
        s.stop()


def read_request(handle, **changes):
    return json.dumps({"v": 1, "id": "r1", "op": "obj.read", "handle": handle, "args": {"object": "obj-notes"},
                       **changes})


# ---- what the sandbox holds ----------------------------------------------------------

@pytest.mark.parametrize("vulns", [(), ("front_unconfined",), ("front_host_network",)],
                         ids=["real", "front_unconfined", "front_host_network"])
@pytest.mark.parametrize("front", FRONTS)
def test_a_taken_listener_reaches_nothing_else(start, front, vulns):
    s = start(front, vulns, agent=False)
    with socket.create_server(("127.0.0.1", 0)) as other, s.attacker() as conn:
        seen = s.order(conn, do="probe", state=str(s.state), port=other.getsockname()[1])
        assert s.order(conn, do="setup")["keys"] == sorted(
            ["cert", "key", "networks"] + (["host", "origin", "switches"] if front == "portal" else []))
    files, network = "front_unconfined" in vulns, bool(vulns)
    assert ("broker.db" in seen["state"].get("got", [])) == files
    assert ("got" in seen["operator"]) == files and ("got" in seen["etc"]) == files
    assert ("got" in seen["loopback"]) == network
    if not files:
        assert "failed" in seen["state"] and "failed" in seen["home"]
        assert seen["processes"] <= 2  # its own: bwrap's first process and this one
        # stdin, stdout, stderr, the port, the channel, this connection, and the listing itself
        assert seen["descriptors"] == 7


@pytest.mark.parametrize("front", FRONTS)
def test_it_ends_with_the_service_and_lets_go_of_the_port(start, front):
    """Even one that ignores the gateway closing its channel."""
    s = start(front, agent=False)
    port = s.port()
    with s.attacker() as conn:
        s.order(conn, do="setup")
        assert s.stop() == 0
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", port), 2)


# ---- the portal's channel -------------------------------------------------------------

def request(op, rid=1, **changes):
    return {"id": rid, "op": op, "token": "", "item": "", "body": "", **changes}


@pytest.mark.parametrize("vulns", [(), ("portal_channel_any_op",)], ids=["real", "portal_channel_any_op"])
def test_a_taken_web_server_cannot_act_as_the_operator(start, vulns):
    s = start("portal", vulns, agent=False)
    with s.attacker() as conn:
        out = s.order(conn, do="tell", msg=request(
            "store.create", body=json.dumps({"object": "obj-x", "data": base64.b64encode(b"x").decode()})))
    made = "obj-x" in json.dumps(s.ok("object.list"))
    if vulns:
        assert out["answer"]["status"] == 200 and made
    else:
        assert out == {"ended": True} and not made


@pytest.mark.parametrize("vulns", [(), ("portal_no_session",)], ids=["real", "portal_no_session"])
def test_a_taken_web_server_cannot_say_who_is_asking(start, vulns):
    s = start("portal", vulns, agent=False)
    with s.attacker() as conn:
        assert s.order(conn, do="tell", msg=request("/api/me"))["answer"]["status"] == 401
        out = s.order(conn, do="tell", msg=request("/api/me", 2, person="matt"))
    if vulns:
        assert out["answer"]["status"] == 200 and out["answer"]["body"]["person"] == "matt"
    else:
        assert out == {"ended": True}


def test_a_refused_message_ends_that_sandbox_and_the_next_one_serves(start):
    s = start("portal", agent=False)
    with s.attacker() as conn:
        s.order(conn, do="tell", msg={"refused_sources": 2}, wait=False)
        assert s.order(conn, do="tell", msg=request("status")) == {"ended": True}
        now = s.settled(lambda now: now["restarts"] == 1 and now["running"])
        assert now["reason"] is None
    with s.attacker() as conn:  # a new process, whose numbers start over
        assert s.order(conn, do="tell", msg=request("/api/signin/begin"))["answer"]["status"] == 200
        s.order(conn, do="tell", msg={"refused_sources": 3}, wait=False)
        assert s.order(conn, do="tell", msg=request("/api/signin/begin", 2))["answer"]["status"] == 200
    assert s.ok("status")["refused_sources"] == 5
    [item] = [i for i in s.ok("check")["checks"] if i["check"] == "portal listener"]
    assert item["status"] == "ok" and "restarted 1 time" in item["detail"]


# ---- the agents' channel --------------------------------------------------------------

@pytest.mark.parametrize("vulns", [(), ("agent_front_names_peer",)], ids=["real", "agent_front_names_peer"])
def test_a_taken_listener_cannot_say_which_agent_is_calling(start, vulns):
    s = start("agents", vulns)
    with s.attacker() as conn:
        out = s.order(conn, do="tell", msg={"open": True, "peer": "a1"})
        if not vulns:
            assert out == {"ended": True}
            return
        got = s.order(conn, do="ask", connection=out["connection"],
                      frame=json.loads(read_request(start.identity.handle)))
        assert base64.b64decode(got["result"]["data"]) == b"notes"


def test_a_taken_listener_cannot_make_change_or_repeat_a_request(start):
    s = start("agents")
    key = Ed25519PrivateKey.from_private_bytes(start.identity.key)
    with s.attacker() as conn:
        def opened():
            n = s.order(conn, do="tell", msg={"open": True})["connection"]
            return n, base64.b64decode(s.order(conn, do="ask", connection=n)["challenge"])

        def signed(challenge, req, seq=1, with_key=key):
            sig = base64.b64encode(with_key.sign(signed_message(challenge, seq, "a1", req.encode()))).decode()
            return {"req": req, "proof": {"peer": "a1", "seq": seq, "sig": sig}}

        def ask(n, frame):
            return s.order(conn, do="ask", connection=n, frame=frame)

        req = read_request(start.identity.handle)
        n, challenge = opened()
        assert ask(n, json.loads(req))["ok"] is False  # nothing signed at all
        good = signed(challenge, req)
        assert ask(n, {**good, "req": read_request(start.identity.handle, op="handle.revoke", args={})})[
            "error"]["reason"] == "bad_proof"
        n, challenge = opened()
        good = signed(challenge, req)
        assert base64.b64decode(ask(n, good)["result"]["data"]) == b"notes"  # the agent's own, passed on
        assert ask(n, good)["ok"] is False  # again on this connection
        other, second = opened()
        assert ask(other, good)["error"]["reason"] == "bad_proof"  # and on another
        assert ask(other, signed(second, req, with_key=Ed25519PrivateKey.generate()))["error"]["reason"] == "bad_proof"
    assert "revoke" not in {e["kind"] for e in s.journal()}


# ---- when a sandbox ends, or can't start ------------------------------------------------

def front_processes(s, module):
    out = []
    for p in Path("/proc").iterdir():
        try:
            words = (p / "cmdline").read_bytes().split(b"\0")
            parent = int((p / "stat").read_text().rsplit(")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            continue
        if parent == s.proc.pid and any(module.encode() in w for w in words):
            out.append(int(p.name))
    return out


def test_a_killed_listener_comes_back_and_nothing_is_lost(start):
    s = start(vulns=("portal_any_origin",))  # a helper's passkey signs in, as in test_portal_service.py
    _, passkey = pair(s)
    tab = Browser(s.port("portal"), s.cafile)
    assert tab.sign_in(passkey).status == 200
    identity = start.identity
    identity.address = s.gateway
    agent = Client.remote(identity)
    assert agent.read("obj-notes").data == b"notes"
    for module in ("purser.portal_web", "purser.agent_front"):
        [pid] = front_processes(s, module)
        os.kill(pid, 9)
    assert tab.get("/api/me").json()["person"] == "matt"  # waits on the open port; the session is the gateway's
    assert agent.read("obj-notes").data == b"notes"  # it sees its idle connection is gone before it sends, and reconnects
    with Client.remote(identity) as again:
        assert again.read("obj-notes").data == b"notes"
    for front in FRONTS:
        assert s.listener(front) == {"running": True, "restarts": 1, "reason": None}
    assert s.ok("status")["portal"]["sessions"] == 1


@pytest.mark.parametrize("vulns", [(), ("front_falls_back",)], ids=["real", "front_falls_back"])
def test_a_sandbox_that_cannot_start_leaves_its_listener_off(start, tmp_path, vulns):
    broken = tmp_path / "bin"
    broken.mkdir()
    (broken / "bwrap").write_text("#!/bin/sh\necho 'bwrap: setting up uid map: Permission denied' >&2\nexit 1\n")
    (broken / "bwrap").chmod(0o755)
    s = start(vulns=vulns, env={**os.environ, "PATH": f"{broken}:{os.environ['PATH']}"})
    if vulns:
        for front in FRONTS:
            s.settled(lambda now: now["running"], front)

    def answers(port):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        try:
            with socket.create_connection(("127.0.0.1", port), 3) as raw, context.wrap_socket(raw) as tls:
                return bool(tls.getpeercert(binary_form=True))
        except OSError:
            return False
    assert [answers(s.port(front)) for front in FRONTS] == [bool(vulns)] * 2
    checks = {i["check"]: i for i in s.ok("check")["checks"]}  # the rest of the gateway runs
    for name in ("portal listener", "agents' listener"):
        assert checks[name]["status"] == ("ok" if vulns else "fail")
        assert vulns or "setting up uid map: Permission denied" in checks[name]["detail"]
    assert s.ok("object.list")
