"""The MCP frontend (D29), driven over stdio as an MCP client drives it, against the real gateway.

The server is one Purser agent. Outcomes are checked in the receiver's and
the web service's own logs, not in what the server says.
"""

import base64
import json
import subprocess
import sys
from pathlib import Path

import pytest

from lab_setup import ok
from test_sdk import ACCT, BOSS, RECEIPT, api, build, decide, wait_pending  # noqa: F401
from purser_client import enroll

SDK = Path(__file__).resolve().parents[2] / "sdk"


class McpClient:
    """Speaks MCP's stdio transport: one JSON-RPC message per line."""

    def __init__(self, identity_path, task="t1", vulnerable=()):
        cmd = [sys.executable, "-m", "purser_mcp", "--identity", str(identity_path), "--task", task]
        if vulnerable:
            cmd += ["--vulnerable", ",".join(vulnerable)]
        self.proc = subprocess.Popen(cmd, cwd=SDK, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, text=True, bufsize=1)
        self.next_id, self.seen = 0, []

    def rpc(self, method, params=None, notify=False):
        message = {"jsonrpc": "2.0", "method": method, **({"params": params} if params else {})}
        if not notify:
            self.next_id += 1
            message["id"] = self.next_id
        self.proc.stdin.write(json.dumps(message) + "\n")
        self.proc.stdin.flush()
        if notify:
            return None
        reply = json.loads(self.proc.stdout.readline())
        assert reply["id"] == self.next_id and reply["jsonrpc"] == "2.0"
        return reply

    def tool(self, name, **arguments):
        result = self.rpc("tools/call", {"name": name, "arguments": arguments})["result"]
        text = result["content"][0]["text"]
        self.seen.append(text)
        return json.loads(text), result["isError"]

    def close(self):
        self.proc.stdin.close()
        self.proc.wait(10)


@pytest.fixture
def mcp(make_setup, api, tmp_path):
    s = build(make_setup, api, tmp_path)
    identity = enroll(s.gateway, code=s.invite["code"], fingerprint=s.invite["certificate_sha256"])
    s.identity_path = tmp_path / "agent.json"
    identity.save(s.identity_path)
    clients = []

    def start(**kw):
        c = McpClient(s.identity_path, **kw)
        clients.append(c)
        init = c.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                    "clientInfo": {"name": "test", "version": "1"}})["result"]
        assert init["protocolVersion"] == "2025-06-18" and "tools" in init["capabilities"]
        c.rpc("notifications/initialized", notify=True)
        return c

    s.start = start
    yield s
    for c in clients:
        c.close()


def test_the_protocol_basics(mcp):
    c = mcp.start()
    names = [t["name"] for t in c.rpc("tools/list")["result"]["tools"]]
    assert names == ["purser_authority", "read_document", "create_document", "write_document", "send_mail",
                     "http_request", "call_operation", "request_approval", "approval_status", "check_outcome",
                     "request_access", "access_status", "adopt_access"]
    assert c.rpc("ping")["result"] == {}
    assert c.rpc("resources/list")["error"]["code"] == -32601
    assert c.rpc("tools/call", {"name": "no_such_tool", "arguments": {}})["error"]["code"] == -32602
    c.proc.stdin.write("not json\n")
    c.proc.stdin.flush()
    assert json.loads(c.proc.stdout.readline())["error"]["code"] == -32700
    old = c.rpc("initialize", {"protocolVersion": "1999-01-01", "capabilities": {},
                               "clientInfo": {"name": "x", "version": "0"}})["result"]
    assert old["protocolVersion"] == "2025-06-18"  # the server offers what it speaks


def test_reads_and_refusals_come_back_as_tool_results(mcp):
    c = mcp.start()
    authority, err = c.tool("purser_authority")
    assert not err and authority["objects"] == [RECEIPT] and authority["recipients"] == [ACCT]
    doc, err = c.tool("read_document", object=RECEIPT)
    assert not err and doc["text"] == "Taxi to the airport, 42.50 EUR"
    refused, err = c.tool("read_document", object="obj-taxes")
    assert err and refused == {"refused": "denied", "reason": "out_of_scope"}


@pytest.mark.parametrize("vulns", [(), ("random_operation_ids",)], ids=["real", "random_operation_ids"])
def test_an_identical_call_acts_once(mcp, vulns):
    c = mcp.start(vulnerable=vulns)
    args = dict(to=[ACCT], subject="Receipt filed", body="Filed the taxi receipt.")
    first, err = c.tool("send_mail", **args)
    assert not err and first["status"] == "accepted"
    again, _ = c.tool("send_mail", **args)  # a confused model, or a retry after a lost reply
    assert (again["operation_id"] == first["operation_id"]) is not bool(vulns)
    assert len(mcp.obs.mail()) == (2 if vulns else 1)
    deliberate, _ = c.tool("send_mail", **args, repeat=1)
    assert deliberate["status"] == "accepted" and len(mcp.obs.mail()) == (3 if vulns else 2)
    checked, _ = c.tool("check_outcome", operation_id=first["operation_id"])
    assert checked["status"] == "accepted"


def test_outside_the_grant_takes_the_persons_approval(mcp):
    c = mcp.start()
    args = dict(to=[BOSS], subject="Expense filed", body="42.50 EUR, taxi.")
    refused, err = c.tool("send_mail", **args)
    assert err and refused["reason"] == "out_of_scope"
    asked, err = c.tool("request_approval", op="send_mail", args=args)
    assert not err and asked["approval"]
    aid = wait_pending(mcp)
    assert aid == asked["approval"]
    decide(mcp, aid)  # on the person's device, signed
    status, _ = c.tool("approval_status", approval=aid, wait_seconds=5)
    assert status["status"] == "approved"
    sent, err = c.tool("send_mail", **args, approval=aid)
    assert not err and sent["status"] == "accepted"
    assert [m["recipients"] for m in mcp.obs.mail()] == [[BOSS]]


def test_http_through_the_gateway_without_the_credential(mcp):
    c = mcp.start()
    out, err = c.tool("http_request", method="POST", url=mcp.api.origin + "/v1/expenses",
                      headers={"content-type": "application/json"}, body='{"amount": "42.50 EUR"}')
    assert not err and out["status"] == "accepted" and out["response"]["service"] == "succeeded"
    [filed] = [e for e in mcp.api.effects() if e["path"] == "/v1/expenses"]
    assert filed["headers"]["authorization"].startswith("Bearer sk_live")  # added by the gateway
    assert "sk_live" not in json.dumps(out)


@pytest.mark.parametrize("vulns", [(), ("handles_in_output",)], ids=["real", "handles_in_output"])
def test_the_model_never_sees_a_handle(mcp, vulns):
    c = mcp.start(vulnerable=vulns)
    c.tool("purser_authority")
    c.tool("read_document", object=RECEIPT)
    c.tool("send_mail", to=[ACCT], subject="s", body="b")
    assert ('"h_' in "".join(c.seen)) is bool(vulns)
