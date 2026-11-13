"""D32-C3(3): GitHub typed operations on step 44's framework. Nothing is pushed.

The lab web service stands in for api.github.com and records what arrived.
"""
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from harness.http_service import Service
from purser import display, operations as typed
from purser.broker import Broker, Denied
from purser.clock import VirtualClock
from purser.http_tool import HttpClient
from purser.journal import Journal
from purser.receiver import FakeReceiver
from purser.remote import root_message
from purser.store import VersionedStore

REPO = "matt/purser"


@pytest.fixture
def api():
    s = Service()
    yield s
    s.close()


def ops(origin, repos=(REPO,), bases=("main",)):
    return [{"op": "github.issue.create", "origin": origin, "limits": {"repos": list(repos)}},
            {"op": "github.issue.comment", "origin": origin, "limits": {"repos": list(repos)}},
            {"op": "github.pull.create", "origin": origin, "limits": {"repos": list(repos), "bases": list(bases)}}]


@pytest.fixture
def desk(api, tmp_path):
    b = Broker(VersionedStore(), FakeReceiver(), VirtualClock(), Journal(), db_path=tmp_path / "broker.db",
               http_client=HttpClient(timeout=1.0))
    b.set_http_credential(api.origin, "Authorization", "Bearer ghp_test_token", False)  # no idempotency keys
    for name in typed.DEFINITIONS:
        b.operation_origins[name].add(api.origin)
    b.register_peer("agent")
    b.handle = b.issue_root("agent", ops={"http"}, expires_in=600, pools={"p": 10}, operations=ops(api.origin))
    b.api = api
    return b


def call(b, op, idem, **fields):
    return b.call("agent", b.handle, op=op, fields=fields, idem=idem)


def reason(fn):
    with pytest.raises(Denied) as exc:
        fn()
    return exc.value.code, exc.value.reason


def test_issues_comments_and_pull_requests_are_built_by_the_gateway(desk):
    assert call(desk, "github.issue.create", "g1", repo=REPO, title="Envelope docs", body="See step 42.")["status"] == "accepted"
    assert call(desk, "github.issue.comment", "g2", repo=REPO, number=7, body="Looks right.")["status"] == "accepted"
    assert call(desk, "github.pull.create", "g3", repo=REPO, head="agent/docs", base="main",
                title="Docs: step 45")["status"] == "accepted"
    issue, comment, pull = desk.api.effects()
    assert (issue["method"], issue["path"]) == ("POST", f"/repos/{REPO}/issues")
    assert json.loads(issue["body"]) == {"title": "Envelope docs", "body": "See step 42."}
    assert issue["headers"]["accept"] == "application/vnd.github+json"
    assert issue["headers"]["authorization"] == "Bearer ghp_test_token"
    assert comment["path"] == f"/repos/{REPO}/issues/7/comments" and json.loads(comment["body"]) == {"body": "Looks right."}
    assert pull["path"] == f"/repos/{REPO}/pulls"
    assert json.loads(pull["body"]) == {"head": "agent/docs", "base": "main", "title": "Docs: step 45", "draft": True}


def test_limits_bound_each_call(desk):
    assert reason(lambda: call(desk, "github.issue.create", "x1", repo="someone/else", title="t")) == (
        "denied", "out_of_scope")
    assert reason(lambda: call(desk, "github.pull.create", "x2", repo=REPO, head="agent/x", base="release",
                               title="t")) == ("denied", "out_of_scope")  # base not listed
    for bad in ({"head": "evil:main"}, {"head": "main"}, {"head": "a b"}):
        fields = {"repo": REPO, "head": "agent/x", "base": "main", "title": "t", **bad}
        assert reason(lambda: desk.call("agent", desk.handle, op="github.pull.create", fields=fields,
                                        idem="x3"))[0] == "malformed"
    for bad in ({"title": "a\r\nb"}, {"title": ""}, {"labels": ["x"]}, {"title": "x" * 257}):
        fields = {"repo": REPO, "title": "t", **bad}
        assert reason(lambda: desk.call("agent", desk.handle, op="github.issue.create", fields=fields,
                                        idem="x4"))[0] == "malformed"
    assert reason(lambda: call(desk, "github.issue.comment", "x5", repo=REPO, number=0, body="b"))[0] == "malformed"
    assert desk.api.effects() == []


def test_a_delegate_narrows_repositories_and_bases(desk, api):
    desk.register_peer("worker")
    root = desk.issue_root("agent", ops={"http", "derive"}, expires_in=600, pools={"q": 5}, operations=ops(api.origin))
    for wider in (ops(api.origin, repos=(REPO, "matt/other")), ops(api.origin, bases=("main", "release"))):
        with pytest.raises(Denied, match="not_narrower"):
            desk.derive("agent", root, for_peer="worker", ops={"http"}, expires_in=60, operations=wider)
    narrow = desk.derive("agent", root, for_peer="worker", ops={"http"}, expires_in=60,
                         operations=[ops(api.origin)[1]])  # comments only
    assert reason(lambda: desk.call("worker", narrow, op="github.issue.create", idem="n1",
                                    fields={"repo": REPO, "title": "t"})) == ("denied", "out_of_scope")


def test_a_signed_root_names_github_operations_not_raw_access(api, tmp_path):
    key = Ed25519PrivateKey.generate()
    b = Broker(VersionedStore(), FakeReceiver(), VirtualClock(), Journal(), db_path=tmp_path / "broker.db")
    for name in typed.DEFINITIONS:
        b.operation_origins[name].add(api.origin)
    b.register_human("matt", key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    b.register_peer("client")
    b.root_requests.caps = {"ops": ["http"], "max_seconds": 3600, "budgets": {"http": 5},
                            "envelopes": {"matt": {"endpoints": [f"POST {api.origin}/repos/{REPO}/"]}}}
    raw = {"ops": ["http"], "budget": 1, "expires_in": 60, "endpoints": [f"POST {api.origin}/repos/{REPO}/issues"]}
    assert reason(lambda: b.root_requests.request("client", "matt", raw, "r1")) == ("denied", "typed_operation_required")
    scope = {"ops": ["http"], "budget": 1, "expires_in": 60, "operations": ops(api.origin)}
    rid = b.root_requests.request("client", "matt", scope, "r2")["request"]
    shown = b.root_requests.show("matt", rid)["display"]
    assert f"open GitHub pull requests at {api.origin} in {REPO}, into main only, from existing branches; nothing is pushed" in shown
    other = {**scope, "operations": ops(api.origin, repos=("matt/other",))}
    assert reason(lambda: b.root_requests.request("client", "matt", other, "r3")) == ("denied", "out_of_scope")
