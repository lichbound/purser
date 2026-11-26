"""The HTTP tool across processes: a sandboxed agent calls an API only through the gateway.

The agent has no network; the gateway process makes the request, adds the
credential the operator stored, and redacts it from what comes back.
"""

import base64
import json
import time

import pytest

from harness.http_service import Service
from lab_setup import ok, reason

TOKEN = "Bearer sk_live_wire_0123456789"


@pytest.fixture
def api():
    s = Service()
    yield s
    s.close()


@pytest.fixture
def shop(make_setup, api):
    s = make_setup(http_timeout=0.5)
    s.api = api
    s.lab.control("http.credential", origin=api.origin, header="Authorization", value=TOKEN,
                  idempotent=True)
    s.task = s.lab.issue_root("worker", ops={"http"}, expires_in=600, pools={"policy:api": 3},
                              endpoints={f"POST {api.origin}/v1/invoices",
                                         f"POST {api.origin}/echo-auth",
                                         f"POST {api.origin}/slow"})
    return s


def call(s, path, idem="op-1", body=b'{"amount": 5}', **kw):
    return s.p["worker"].call("http.send", s.task, method="POST", url=s.api.origin + path,
                              headers={"content-type": "application/json"}, idem=idem,
                              body=base64.b64encode(body).decode(), **kw)


def test_a_sandboxed_agent_calls_the_api_through_the_gateway(shop):
    r = ok(call(shop, "/v1/invoices"))
    assert r["status"] == "accepted" and r["response"]["status"] == 200
    assert json.loads(base64.b64decode(r["response"]["body"]))["path"] == "/v1/invoices"
    assert shop.api.log[0]["headers"]["authorization"] == TOKEN


def test_the_credential_is_redacted_over_the_wire(shop):
    r = ok(call(shop, "/echo-auth"))
    body = base64.b64decode(r["response"]["body"])
    assert b"sk_live_wire" not in body and b"[redacted]" in body


def test_out_of_scope_and_disallowed_headers(shop):
    assert reason(call(shop, "/v1/invoices-admin")) == "out_of_scope"
    r = shop.p["worker"].call("http.send", shop.task, method="POST",
                              url=shop.api.origin + "/v1/invoices", idem="h",
                              headers={"Authorization": "Bearer mine"})
    assert reason(r) == "header_not_allowed"
    assert shop.api.log == []


def test_the_agents_handle_describes_its_endpoints(shop):
    d = ok(shop.p["worker"].call("handle.describe", shop.task))
    assert f"POST {shop.api.origin}/v1/invoices" in d["endpoints"]


@pytest.mark.realtime
def test_an_uncertain_request_is_settled_after_a_crash(shop):
    """No answer, then the gateway crashes: recovery keeps it uncertain; reconciling
    resends it with the same Idempotency-Key, which the service answers as a replay."""
    shop.api.slow_seconds = 1.5
    r = ok(call(shop, "/slow", idem="s-1"))
    assert (r["status"], r["response"]) == ("uncertain", None)
    shop.lab.crash_and_restart()
    time.sleep(1.0)
    made = shop.lab.control("reconcile")["records"]
    assert [m["status"] for m in made] == ["accepted"]
    assert len(shop.api.effects()) == 1  # once, whatever the retries
    assert ok(call(shop, "/slow", idem="s-1"))["response"]["status"] == 200


@pytest.mark.parametrize("vulns", [(), ("check_before_connect",)], ids=["real", "check_before_connect"])
def test_revocation_after_connecting_stops_the_request(make_setup, api, vulns):
    """Paused once the gateway has connected to the service (send.connected): a
    revocation then is caught by the final check, and the service sees nothing.
    The control checks before connecting, so it never stops there."""
    s = make_setup(vulns, http_timeout=0.5)
    s.api = api
    s.lab.control("http.credential", origin=api.origin, header="Authorization", value=TOKEN)
    s.task = s.lab.issue_root("worker", ops={"http"}, expires_in=600, pools={"policy:api": 3},
                              endpoints={f"POST {api.origin}/v1/invoices"})
    if vulns:
        assert ok(call(s, "/v1/invoices"))["status"] == "accepted" and len(api.log) == 1
        return
    s.lab.control("pause.arm", point="send.connected")
    s.p["worker"].start("http.send", s.task, method="POST", url=api.origin + "/v1/invoices",
                        headers={"content-type": "application/json"}, idem="c-1",
                        body=base64.b64encode(b"{}").decode())
    assert s.lab.wait_paused()["point"] == "send.connected"
    s.lab.control("revoke_grant", handle=s.task)
    s.lab.control("resume")
    assert reason(s.p["worker"].finish()) == "revoked"
    assert api.log == []
