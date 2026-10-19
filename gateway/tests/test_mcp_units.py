"""The MCP server's own rules, without a gateway (D29): content-derived IDs and the protocol's edges."""

import io
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk"))
from purser_mcp import PurserMCP  # noqa: E402


class Untouchable:
    """A client the tests below must never reach."""
    handle = "h_secret"

    def __getattr__(self, name):
        raise AssertionError(f"reached the gateway: {name}")


def server(task="t1", vulns=()):
    return PurserMCP(Untouchable(), task, vulns)


def test_the_same_content_is_the_same_id_however_its_written():
    s = server()
    a = s.operation_id("send_mail", {"to": ["a@b.example"], "subject": "s", "body": "b"})
    b = s.operation_id("send_mail", {"body": "b", "subject": "s", "to": ["a@b.example"]})
    assert a == b and a.startswith("mcp:t1:send_mail:")
    assert s.operation_id("send_mail", {"to": ["a@b.example"], "subject": "s", "body": "b", "repeat": 0}) == a


def test_anything_different_is_a_different_id():
    s = server()
    base = {"to": ["a@b.example"], "subject": "s", "body": "b"}
    ids = {s.operation_id("send_mail", base),
           s.operation_id("send_mail", {**base, "body": "b!"}),
           s.operation_id("send_mail", {**base, "repeat": 1}),
           s.operation_id("http_request", base),
           server("t2").operation_id("send_mail", base)}
    assert len(ids) == 5


def test_a_task_name_must_be_a_valid_id_part():
    with pytest.raises(ValueError):
        server("bad task")


@pytest.mark.parametrize("extra", [{"approval": "a_1"}, {"repeat": 1}])
def test_an_approval_request_takes_only_the_tools_own_arguments(extra):
    result = server().call_tool("request_approval", {"op": "send_mail", "args": {
        "to": ["a@b.example"], "subject": "s", "body": "b", **extra}})
    assert result["isError"] and "without approval or repeat" in result["content"][0]["text"]


def test_notifications_get_no_reply_and_garbage_gets_an_error():
    s = server()
    out = io.StringIO()
    s.serve(io.StringIO('{"jsonrpc": "2.0", "method": "notifications/initialized"}\n'
                        '[1, 2]\n'
                        '\n'
                        '{"jsonrpc": "2.0", "id": 7, "method": "ping"}\n'), out)
    replies = [json.loads(line) for line in out.getvalue().splitlines()]
    assert [r.get("id") for r in replies] == [None, 7]
    assert replies[0]["error"]["code"] == -32600 and replies[1]["result"] == {}


def test_a_byte_order_mark_before_the_first_message_is_ignored():
    out = io.StringIO()
    message = "\ufeff" + json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}) + "\n"
    server().serve(io.StringIO(message), out)
    assert json.loads(out.getvalue()) == {"jsonrpc": "2.0", "id": 1, "result": {}}
