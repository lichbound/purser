"""The MCP server's own rules, without a gateway (D29): content-derived IDs and the protocol's edges."""

import io
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk"))
from purser_mcp import PurserMCP  # noqa: E402
from purser_mcp.server import ACCESS_TOOLS, OPERATIONS, TOOLS  # noqa: E402

from purser import operations as typed  # noqa: E402  (what the MCP server's examples must match)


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


# ---- typed operations: what the tools tell a model must be what the gateway takes (step 62) ----

def test_every_operation_the_gateway_has_is_described_with_a_request_it_accepts():
    assert set(OPERATIONS) == set(typed.DEFINITIONS)
    for name, shown in OPERATIONS.items():
        definition = typed.DEFINITIONS[name]
        assert definition.origins == {shown["origin"]}, name
        entry = typed.canonical_entry({"op": name, "origin": shown["origin"], "limits": shown["limits"]},
                                      lambda op: typed.DEFINITIONS[op].origins)
        built = definition.build(shown["fields"], entry["limits"])
        assert built.method == "POST" and built.body, name


def test_the_tools_name_every_operation_and_its_fields():
    scope = next(t for t in ACCESS_TOOLS if t["name"] == "request_access")["inputSchema"]["properties"]["scope"]
    asked = scope["properties"]["operations"]
    assert asked["items"]["properties"]["op"]["enum"] == list(OPERATIONS)
    assert set(asked["items"]["properties"]["origin"]["enum"]) == {o["origin"] for o in OPERATIONS.values()}
    call = next(t for t in TOOLS if t["name"] == "call_operation")["description"]
    for name, shown in OPERATIONS.items():
        assert f"{name} {json.dumps(shown['limits'])}" in asked["description"]
        assert f"{name} {json.dumps(shown['fields'])}" in call


def test_authority_shows_everything_the_gateway_bounds():
    described = {"ops": ["http"], "objects": [], "recipients": [], "endpoints": [], "accounts": [], "writes": [],
                 "pins": {}, "max_recipients": None, "sends_left": 2, "reads_left": 7, "expires_in": 60.0,
                 "operations": [{"op": "github.issue.create", "origin": "https://api.github.com",
                                 "limits": {"repos": ["me/x"]}}], "spend_left": {"usd": 500}, "status": "active",
                 "creates": {"folder": "proj:src/", "left": 3}}

    class Described:
        def describe(self):
            return dict(described)
    shown = json.loads(PurserMCP(Described(), "t").call_tool("purser_authority", {})["content"][0]["text"])
    assert shown == described


def test_a_long_document_is_read_in_parts_and_loses_nothing():
    from types import SimpleNamespace
    from purser_mcp.server import TEXT_LIMIT
    text = "".join(f"line {i} \u00e9\n" for i in range(4000))

    class Long:
        def read(self, object, version=None):
            return SimpleNamespace(data=text.encode(), version=version or 3)
    s, got, start = PurserMCP(Long(), "t"), "", 0
    while True:
        part = json.loads(s.call_tool("read_document", {"object": "o", **({"start": start, "version": 3} if start else {})})
                          ["content"][0]["text"])
        assert part["characters"] == len(text) and len(part["text"]) <= TEXT_LIMIT and part["version"] == 3
        got += part["text"]
        if not part.get("truncated"):
            break
        start = part["next_start"]
    assert got == text and len(text) > 2 * TEXT_LIMIT and "next_start" not in part


def test_a_short_document_reads_as_before():
    from types import SimpleNamespace

    class Short:
        def read(self, object, version=None):
            return SimpleNamespace(data=b"hi", version=1)
    r = PurserMCP(Short(), "t").call_tool("read_document", {"object": "o"})
    assert json.loads(r["content"][0]["text"]) == {"object": "o", "version": 1, "text": "hi"}
