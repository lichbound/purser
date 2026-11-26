"""Delivered isn't done: an HTTP result says what the service answered.

`accepted` means the request reached the service, so its budget is spent.
It says nothing about whether the service did what was asked. A 404 or a
500 is still delivered. The result now carries the service's own outcome
next to it, and status.get shows that outcome beside the effect's.
"""

import time

import pytest

from harness.http_service import Service
from purser.broker import Broker
from purser.clock import VirtualClock
from purser.http_tool import HttpClient, service_outcome
from purser.journal import Journal
from purser.receiver import FakeReceiver
from purser.store import VersionedStore


@pytest.fixture
def api():
    s = Service()
    yield s
    s.close()


def make_gateway(api, timeout=1.0):
    b = Broker(VersionedStore(), FakeReceiver(), VirtualClock(), Journal(),
               http_client=HttpClient(timeout=timeout))
    b.set_http_credential(api.origin, "Authorization", "Bearer secret-token-1", idempotent=True)
    task = b.issue_root("agent", ops={"http"}, expires_in=600, pools={"policy:api": 10},
                        endpoints={f"POST {api.origin}/status", f"POST {api.origin}/slow"})
    return b, task


def call(b, task, api, path, idem):
    return b.http_send("agent", task, method="POST", url=api.origin + path, headers={},
                       body=b"{}", idem=idem)


@pytest.mark.parametrize("code, service", [(201, "succeeded"), (302, "redirected"),
                                           (404, "refused"), (422, "refused"), (500, "failed"),
                                           (503, "failed")])
def test_delivered_and_what_the_service_said_are_separate(api, code, service):
    b, task = make_gateway(api)
    r = call(b, task, api, f"/status/{code}", f"op-{code}")
    assert r["status"] == "accepted"  # it reached the service: the budget is spent
    assert (r["response"]["status"], r["response"]["service"]) == (code, service)
    assert b.pool("policy:api").spent == 1


def test_status_get_shows_the_services_answer(api):
    b, task = make_gateway(api)
    call(b, task, api, "/status/500", "op-1")
    did = next(e["id"] for e in b.journal.entries if e["kind"] == "send")
    kinds = {e["kind"]: e for e in b.status_for("agent", task, did)}
    assert kinds["outcome"]["status"] == "accepted"
    assert (kinds["http_answer"]["http_status"], kinds["http_answer"]["service"]) == (500, "failed")


def test_a_repeat_returns_the_same_answer(api):
    b, task = make_gateway(api)
    first = call(b, task, api, "/status/404", "op-1")
    assert call(b, task, api, "/status/404", "op-1") == first
    assert first["response"]["service"] == "refused"


@pytest.mark.realtime
def test_reconciling_records_the_answer_too(api):
    api.slow_seconds = 0.8
    b, task = make_gateway(api, timeout=0.3)
    assert call(b, task, api, "/slow", "op-1")["status"] == "uncertain"
    time.sleep(1.0)
    b.reconcile()
    did = next(e["id"] for e in b.journal.entries if e["kind"] == "send")
    answers = [e for e in b.status_for("agent", task, did) if e["kind"] == "http_answer"]
    assert [(a["http_status"], a["service"]) for a in answers] == [(200, "succeeded")]


def test_the_classification():
    assert [service_outcome(c) for c in (200, 299, 300, 399, 400, 499, 500, 599)] == [
        "succeeded", "succeeded", "redirected", "redirected", "refused", "refused",
        "failed", "failed"]
