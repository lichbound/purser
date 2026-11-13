"""D32-C2 typed operations across real processes: an SDK agent over pinned TLS, and
the MCP tool driven as a model would. The lab web service's log shows what arrived."""
import json
import sys
from pathlib import Path
from urllib.parse import parse_qsl

import pytest

from harness.http_service import Service
from lab_setup import ok

SDK = Path(__file__).resolve().parents[2] / "sdk"
sys.path.insert(0, str(SDK))
from purser_client import Client, Denied, enroll  # noqa: E402
from purser_mcp.server import PurserMCP  # noqa: E402


@pytest.fixture
def api():
    s = Service()
    yield s
    s.close()


@pytest.fixture
def agent(make_setup, api):
    s = make_setup(tls=True, http_timeout=2.0)
    s.api = api
    s.lab.control("http.credential", origin=api.origin, header="Authorization", value="Bearer sk_test_wire",
                  idempotent=True)
    for name in ("stripe.invoice_item.create", "gemini.generate"):
        s.lab.control("operation.origin", name=name, origin=api.origin)
    stripe = {"op": "stripe.invoice_item.create", "origin": api.origin,
              "limits": {"customers": ["cus_A"], "currency": "usd", "amount_max": 5000}}
    s.lab.register_person("client")
    root = s.lab.issue_root("client", ops={"http", "derive"}, expires_in=3600, pools={"p": 5},
                            operations=[stripe], spend={"usd": 6000})
    invite = ok(s.p["client"].call("agent.invite", root, name="biller", ops=["http"], expires_in=1800,
                                   operations=[{**stripe, "limits": {**stripe["limits"], "amount_max": 4000}}]))
    s.identity = enroll(f"127.0.0.1:{s.lab.remote_port}", code=invite["code"],
                        fingerprint=invite["certificate_sha256"])
    return s


def test_an_sdk_agent_calls_a_typed_operation(agent):
    with Client.remote(agent.identity) as c:
        assert "typed_operations" in c.features
        shown = c.describe()
        assert shown["operations"][0]["limits"]["amount_max"] == 4000 and shown["spend_left"] == {"usd": 6000}
        out = c.operation("stripe.invoice_item.create", {"customer": "cus_A", "amount": 3000}, idem="w1")
        assert out.accepted and out.response.status == 200
        again = c.operation("stripe.invoice_item.create", {"customer": "cus_A", "amount": 3000}, idem="w1")
        assert again.decision == out.decision  # the same ID is the same effect
        with pytest.raises(Denied, match="over_limit"):
            c.operation("stripe.invoice_item.create", {"customer": "cus_A", "amount": 4001}, idem="w2")
        with pytest.raises(Denied, match="budget_exhausted"):  # 3000 of 6000 left; the invite's own ceiling is 4000
            c.operation("stripe.invoice_item.create", {"customer": "cus_A", "amount": 3001}, idem="w3")
        with pytest.raises(Denied, match="out_of_scope"):  # no raw access to the endpoint
            c.http("POST", agent.api.origin + "/v1/invoiceitems", idem="w4", body=b"amount=1&currency=usd")
    (sent,) = agent.api.effects()
    assert sent["path"] == "/v1/invoiceitems"
    assert parse_qsl(sent["body"].decode()) == [("amount", "3000"), ("currency", "usd"), ("customer", "cus_A")]


def test_the_mcp_tool_calls_it_and_an_identical_call_acts_once(agent):
    with Client.remote(agent.identity) as c:
        mcp = PurserMCP(c, "billing")
        args = {"op": "stripe.invoice_item.create", "fields": {"customer": "cus_A", "amount": 1200}}
        first = mcp.handlers["call_operation"](args)
        assert first["status"] == "accepted" and first["response"]["status"] == 200
        assert mcp.handlers["call_operation"](args)["operation_id"] == first["operation_id"]
        refused = None
        try:
            mcp.handlers["call_operation"]({**args, "fields": {"customer": "cus_B", "amount": 1}})
        except Exception as exc:  # the server turns this into a readable tool result
            refused = str(exc)
        assert refused and "out_of_scope" in refused
    assert len(agent.api.effects()) == 1
    assert json.loads(agent.api.effects()[0]["headers"].get("content-length", "0")) > 0
