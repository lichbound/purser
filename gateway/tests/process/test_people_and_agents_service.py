"""D36 slice 2 (step 66) through a running service: one command gives a person access, one string
connects their agent with the access they picked, and they can remove it.

The operator's command, the agent's `connect` and its MCP server each run as their own process, and
the person's phone is a software passkey in the portal. Outcomes are read from the state database,
service.json, the document that arrives, and each process's own output.
"""
import json
import os
import sqlite3
import subprocess
import sys

import pytest

from harness.portal_lab import Browser
from test_connect_agent import DEVICE, decide
from test_first_person import act, first_device, shows
from test_phone_enrollment import Home, journal, phone
from test_service import GATEWAY
from test_mcp import McpClient
from purser_client import Client, Identity

NAME = "laptop-agent"


@pytest.fixture
def home(tmp_path):
    h = Home(tmp_path)
    yield h
    h.stop()


def envelopes(s):
    return json.loads((s.state / "service.json").read_text())["root_request_caps"]["envelopes"]


def connect(tmp_path, text, name=NAME):
    env = {**os.environ, "HOME": str(tmp_path / "laptop")}
    (tmp_path / "laptop").mkdir(exist_ok=True)
    r = subprocess.run([sys.executable, str(DEVICE / "purser_agent.py"), "connect"], input=text + "\n", env=env,
                       capture_output=True, text=True, timeout=60)
    return r, tmp_path / "laptop" / ".purser-agent" / f"{name}.json"


def note(s, tmp_path, name="obj-plan", text="the plan"):
    (tmp_path / "plan.txt").write_text(text)
    out = subprocess.run([sys.executable, "-m", "purser.admin", "--state", str(s.state), "doc", "add", name,
                          str(tmp_path / "plan.txt"), "--owner", "matt"], cwd=GATEWAY, capture_output=True, text=True)
    assert out.returncode == 0, out.stderr


def picked(s, tmp_path, tab, p, budget=1):
    """The string for an agent that will ask to read obj-plan and email the one allowed address."""
    note(s, tmp_path)
    c = tab.get("/api/connect").json()
    assert c["documents"] == [{"object": "obj-plan", "level": "write"}] and c["recipients"] == ["friend@example.test"]
    access = {"ops": ["read", "send"], "objects": ["obj-plan"], "writes": [], "recipients": c["recipients"],
              "budget": budget, "expires_in": 600, "accounts": c["mail_accounts"]}
    begin, finish = act(tab, p, "invite_agent", json.dumps({"agent": NAME, "access": access}))
    assert finish.status == 200, finish.body
    assert "Read: obj-plan" in begin["display"]
    return finish.json()["invitation"]


def test_one_string_connects_an_agent_that_works_once_its_access_is_signed_and_can_be_removed(home, tmp_path):
    s = home.start()
    tab, p, _ = first_device(home, s)
    inv = picked(s, tmp_path, tab, p)
    r, state = connect(tmp_path, inv["connection"])
    assert r.returncode == 0, r.stderr
    assert "claude mcp add" in r.stdout and str(state) in r.stdout and inv["code"] not in r.stdout
    assert state.stat().st_mode & 0o777 == 0o600
    [waiting] = tab.get("/api/pending").json()["pending"]
    assert waiting["first_access"] == "picked" and waiting["requested_by"] == [NAME]
    assert tab.get(f"/api/approval?id={waiting['approval']}").json()["first_access"] == "picked"
    agent = McpClient(state, task=NAME)
    try:
        shown, _ = agent.tool("purser_authority")
        assert shown["ops"] == [] and shown["first_access"]["status"] == "pending"
        refused, bad = agent.tool("read_document", object="obj-plan")
        assert bad and refused["reason"] == "op_not_granted"  # nothing works before the signature
        assert decide(tab, p, waiting["approval"]).status == 200
        got, bad = agent.tool("read_document", object="obj-plan")  # and nothing more is needed after it
        assert not bad and got["text"] == "the plan"
        shown, _ = agent.tool("purser_authority")
        assert shown["ops"] == ["read", "send"] and "first_access" not in shown
        again = McpClient(state, task="another")  # another task takes up the same grant, with one budget
        try:
            assert again.tool("read_document", object="obj-plan")[0]["text"] == "the plan"
        finally:
            again.close()
        listed = tab.get("/api/agents").json()
        assert [g["agent"] for g in listed["grants"]] == [NAME] and listed["invitations"][0]["status"] == "redeemed"
        # The person removes it, from the portal, with a signature.
        begin, finish = act(tab, p, "remove_agent", NAME)
        assert NAME in begin["display"] and finish.status == 200, finish.body
        for _ in range(4):  # said every time, never as a lost answer
            refused, bad = agent.tool("read_document", object="obj-plan")
            assert bad and refused["reason"] == "unknown_session" and "removed it" in refused["meaning"]
        r, _ = connect(tmp_path, inv["connection"])
        assert r.returncode != 0 and "was removed from Purser" in r.stderr and "can still ask" not in r.stderr
    finally:
        agent.close()
    with Client.remote(Identity.load(state)) as client:
        with pytest.raises(Exception, match="unknown_session"):
            client.call("hello")
    listed = tab.get("/api/agents").json()
    assert listed["grants"] == [] and listed["invitations"][0]["status"] == "removed"
    with sqlite3.connect(s.state / "broker.db") as db:
        assert db.execute("SELECT COUNT(*) FROM sessions").fetchone() == (0,)
    # The same name again, on the same computer.
    old = state.read_bytes()
    begin, finish = act(tab, p, "invite_agent", NAME)
    r, _ = connect(tmp_path, finish.json()["invitation"]["connection"])
    assert r.returncode == 0, r.stderr
    assert state.read_bytes() != old
    with Client.remote(Identity.load(state)) as client:
        assert client.call("hello")


def test_a_second_window_says_why_it_cant_and_takes_over_when_the_first_closes(home, tmp_path):
    s = home.start()
    tab, p, _ = first_device(home, s)
    begin, finish = act(tab, p, "invite_agent", NAME)
    r, state = connect(tmp_path, finish.json()["invitation"]["connection"])
    first = McpClient(state, task=NAME)
    try:
        assert not first.tool("purser_authority")[1]
        second = McpClient(state, task=NAME)
        try:
            assert "adopt_access" in {t["name"] for t in second.rpc("tools/list")["result"]["tools"]}
            said, bad = second.tool("purser_authority")
            assert bad and said["in_use"] and "Another program" in said["meaning"]
            first.close()
            assert not second.tool("purser_authority")[1]
            third = McpClient(state, task=NAME)
            assert third.tool("purser_authority")[0]["in_use"]
            third.close()
        finally:
            second.close()
    finally:
        if first.proc.poll() is None:
            first.close()


def test_removing_closes_the_agents_open_connection(home, tmp_path):
    s = home.start()
    tab, p, _ = first_device(home, s)
    r, state = connect(tmp_path, act(tab, p, "invite_agent", NAME)[1].json()["invitation"]["connection"])
    assert r.returncode == 0 and "It asked for" not in r.stdout, r.stderr
    client = Client.remote(Identity.load(state))
    assert client.call("hello")["peer"] == NAME
    sock = client.transport.sock
    assert act(tab, p, "remove_agent", NAME)[1].status == 200
    sock.settimeout(10)
    assert sock.recv(1) == b""  # closed by the gateway, with nothing asked of it
    client.close()


def test_connecting_twice_with_one_string_finishes_the_same_agent(home, tmp_path):
    s = home.start()
    tab, p, _ = first_device(home, s)
    inv = picked(s, tmp_path, tab, p)
    r, state = connect(tmp_path, inv["connection"])
    assert r.returncode == 0, r.stderr
    before = state.read_bytes()
    r, _ = connect(tmp_path, inv["connection"])
    assert r.returncode == 0 and state.read_bytes() == before, r.stderr
    assert len(tab.get("/api/pending").json()["pending"]) == 1
    # Someone else with the same string has another key.
    (tmp_path / "thief").mkdir()
    r, stolen = connect(tmp_path / "thief", inv["connection"])
    assert r.returncode != 0 and "invite_closed" in r.stderr and not stolen.exists()


def test_a_lost_reply_is_answered_again_for_the_same_key_over_the_wire(home, tmp_path):
    from purser_client import enroll, new_key
    s = home.start()
    tab, p, _ = first_device(home, s)
    inv = act(tab, p, "invite_agent", NAME)[1].json()["invitation"]
    key = new_key()

    def join(k):
        return enroll(inv["address"], code=inv["code"], fingerprint=inv["certificate_sha256"], key=k)
    assert join(key) == join(key)
    with pytest.raises(Exception, match="invite_closed"):
        join(new_key())


def test_the_connect_page_needs_a_session(home):
    s = home.start()
    assert s.portal.get("/api/connect").status == 401


# ---- one command gives another person access (D36(4)) --------------------------------------

class Add:
    """`purser-admin person add`, run as an operator would: answers typed, output read."""

    def __init__(self, s, person, *flags):
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "purser.admin", "--state", str(s.state), "person", "add", person, *flags,
             "--poll", "0.2"], cwd=GATEWAY, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, bufsize=1)
        self.said = ""

    def until(self, marker):
        while marker not in self.said:
            c = self.proc.stdout.read(1)
            assert c, f"ended before {marker!r}: {self.said} {self.proc.stderr.read()}"
            self.said += c
        return self.said

    def type(self, text):
        self.proc.stdin.write(text + "\n")
        self.proc.stdin.flush()

    def end(self):
        out, err = self.proc.communicate(timeout=30)
        self.said += out
        return self.proc.returncode, err


def code_in(said):
    return said.split("#enroll=", 1)[1].split()[0]


def test_one_command_limits_links_tells_and_confirms_a_new_person(home):
    s = home.start()
    first_device(home, s)
    run = Add(s, "sam")
    run.until("Who may sam's agents email?")
    assert "enroll=" not in run.said and "sam" not in envelopes(s)
    run.type("Friend@Example.test, @team.example")
    said = run.until("Waiting for the passkey")
    assert envelopes(s)["sam"] == {"recipients": ["@team.example", "friend@example.test"], "endpoints": [],
                                   "public_domains": []}  # limited before the link was usable
    assert envelopes(s)["matt"]["recipients"] == ["friend@example.test"]
    message = said.split("The message to send sam", 1)[1]
    for words in ("Hi sam", "network https://portal.test:8755 is on", "Within 15 minutes", "read me the fingerprint",
                  f"#enroll={code_in(said)}", "Connect an agent"):
        assert words in message
    sam = phone()
    assert s.portal.enroll(sam, code_in(said)).status == 200
    said = run.until("Same on the phone?")
    assert shows(sam) in said and "in a call" in said
    run.type("y")
    assert run.end()[0] == 0
    tab = Browser(s.portal.port, home.cafile)
    assert tab.sign_in(sam).status == 200
    assert tab.get("/api/connect").json()["recipients"] == ["@team.example", "friend@example.test"]
    assert any(e["kind"] == "operator" and e["action"] == "envelope.change" and e["person"] == "sam" for e in journal(s))


def test_a_mistyped_address_makes_no_link_and_changes_nothing(home):
    s = home.start()
    before = (s.state / "service.json").read_bytes()
    code, err = Add(s, "sam", "--may-email", "@gmail.com").end()
    assert code == 1 and "everyone who uses gmail.com; name the addresses instead" in err
    code, err = Add(s, "sam", "--may-email", "friend@example.test,sam@").end()
    assert code == 1 and "'sam@' is not an email address" in err and "Error" not in err
    for entry in ("sam@", "@gmail.com"):  # and the service refuses them itself
        assert not s.op("person.add", person="sam", recipients=[entry])["ok"]
    assert (s.state / "service.json").read_bytes() == before
    assert s.op("person.pending", person="sam")["result"]["pending"] == []


def test_a_mistyped_answer_is_asked_again(home):
    s = home.start()
    run = Add(s, "sam")
    run.until("Who may")
    run.type("sam@")
    said = run.until("Please answer again")
    assert "'sam@' is not an email address, or @domain" in said and "sam" not in envelopes(s)
    run.type("friend@example.test")
    run.until("Waiting for the passkey")
    assert envelopes(s)["sam"]["recipients"] == ["friend@example.test"]
    run.proc.kill()
    run.end()


def test_running_it_again_asks_nothing_twice_and_never_widens(home):
    s = home.start()
    run = Add(s, "sam", "--may-email", "friend@example.test")
    run.until("Waiting for the passkey")
    run.proc.kill()
    run.end()
    run = Add(s, "sam")  # no question now
    assert "Who may" not in run.until("Waiting for the passkey")
    run.proc.kill()
    run.end()
    code, err = Add(s, "sam", "--may-email", "friend@example.test,other@example.test").end()
    assert code == 1 and "envelope change" in err
    assert envelopes(s)["sam"]["recipients"] == ["friend@example.test"]


def test_no_answer_makes_no_link(home):
    s = home.start()
    run = Add(s, "sam")
    run.until("Who may")
    code, err = run.end()
    assert code == 1 and "--may-email" in err and "enroll=" not in run.said and "sam" not in envelopes(s)


def test_someone_already_enrolled_is_refused_before_any_question(home):
    config = json.loads((home.state / "service.json").read_text())
    config["root_request_caps"]["envelopes"] = {}  # so there would be a question to ask
    (home.state / "service.json").write_text(json.dumps(config))
    s = home.start()
    first_device(home, s)
    run = Add(s, "matt")
    code, err = run.end()
    assert code == 1 and "already_enrolled" in err and "Who may" not in run.said


def test_limits_arent_changed_for_someone_already_enrolled(home):
    s = home.start()
    first_device(home, s)
    reply = s.op("person.add", person="matt", recipients=["other@example.test"])
    assert reply["error"]["reason"] == "already_enrolled"
    assert envelopes(s)["matt"]["recipients"] == ["friend@example.test"]


def test_the_message_for_a_tailscale_portal_starts_with_the_share():
    from purser.admin import welcome
    lines = welcome("sam", "https://gateway.tail1234.ts.net:8755", "LINK", 15)
    assert "Install Tailscale" in lines[1] and "LINK" in lines[2]
