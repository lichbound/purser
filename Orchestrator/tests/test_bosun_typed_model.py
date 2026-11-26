"""Typed Gemini (D34, slice 11): analysts call `gemini.generate` under a person-signed root.

A signed root may not grant raw access to an endpoint a typed operation covers (D32-C2),
so the coordinator asks for the typed operation, with one model and an output-token
ceiling, and its analysts' model grants hold only that. The gateway builds every
request. The service reaches the stand-in Gemini through the gateway's test-only
launcher; outcomes come from the stand-in's own log and the gateway's journal.
"""

import json
import subprocess
import sys

import pytest

from bosun import signed
from bosun.assignments import WorkerState
from bosun.channel import read_bundle
from bosun.client import PurserError
from bosun.recovery import RecoveryRequired
from bosun.schedule import tick
from bosun.service_run import configuration, connect
from person_device import Person
from service_fixture import GATEWAY
from test_bosun_model import Described, FakeGemini, KEY, MODEL
from test_bosun_signed import CAPS, INBOX, SignedService, _journal

CEILING = 2048


def endpoint(origin):
    return f"POST {origin}/v1beta/models/{MODEL}:generateContent"


class TypedService(SignedService):
    def __init__(self, directory, gemini):
        self.lab_origins = {"gemini.generate": gemini.base}
        caps = {**CAPS, "envelopes": {"test-person": {"recipients": [INBOX], "endpoints": [endpoint(gemini.base)]}}}
        state = directory / "service"
        state.mkdir(parents=True, mode=0o700)
        (state / "service.json").write_text(json.dumps({"locker": "file", "root_request_caps": caps,
                                                        "settle_seconds": 0, "health_seconds": 0}))
        (state / "service.json").chmod(0o600)
        super(SignedService, self).__init__(directory)
        # The key goes in as an operator would type it; no Bosun file ever holds it.
        stored = subprocess.run([sys.executable, "-m", "purser.admin", "--state", str(self.state), "credential",
                                 "set", gemini.base, "--header", "x-goog-api-key"], cwd=GATEWAY, input=KEY,
                                text=True, capture_output=True, timeout=60, start_new_session=True)
        assert stored.returncode == 0, stored.stderr


@pytest.fixture
def typed_home(tmp_path):
    gemini = FakeGemini()
    service = TypedService(tmp_path, gemini)
    try:
        yield service, Person(service), gemini
    finally:
        service.close()
        gemini.close()


def found(value, key):
    """Every value under `key`, at any depth of a journal entry."""
    if isinstance(value, dict):
        yield from ([value[key]] if key in value else [])
        for v in value.values():
            yield from found(v, key)
    elif isinstance(value, list):
        for v in value:
            yield from found(v, key)


def model_for(gemini):
    return {"op": "gemini.generate", "origin": gemini.base, "model": MODEL, "max_output_tokens": CEILING}


def enroll(service, invitation, **kw):
    options = dict(person="test-person", recipient=INBOX, grant_recipient=INBOX, confirmed_send=True,
                   reports=4, wait=0, sleep=lambda s: None)
    options.update(kw)
    return signed.setup(service.state, service.directory / "bosun", invitation=invitation, **options)


def test_analysts_call_typed_gemini_under_a_signed_root(typed_home):
    service, person, gemini = typed_home
    model = model_for(gemini)
    invitation = person.invite()
    with pytest.raises(signed.Waiting):
        enroll(service, invitation, model=model, model_calls=2)
    [request] = person.pending()
    assert person.decide(request)["ok"]
    config_path = enroll(service, invitation, model=model, model_calls=2)

    # The person approved the typed operation, never a raw endpoint.
    scope = read_bundle(config_path.parent / "authority.json")["scope"]
    assert "endpoints" not in scope and "http" in scope["ops"]
    assert scope["operations"] == [{"op": "gemini.generate", "origin": gemini.base,
                                    "limits": {"models": [MODEL], "max_output_tokens": CEILING}}]
    assert scope["budget"] == 4 * (2 * 2 + 1)
    config = configuration(config_path)
    assert KEY not in config_path.read_text()
    described = connect(config).describe(config["parent"])
    assert described["operations"] == scope["operations"] and not described.get("endpoints")

    result = tick(config_path, service.directory / "runs", "weekly")
    assert result["state"] == "complete", result
    assert len(service.provider.submissions) == 1

    # The stand-in's own log: two turns per analyst, the key Purser added, the request the
    # gateway built with its own generationConfig, and nothing the analysts could widen.
    assert len(gemini.calls) == 4
    assert {c["key"] for c in gemini.calls} == {KEY}
    assert {c["path"] for c in gemini.calls} == {f"/v1beta/models/{MODEL}:generateContent"}
    assert all(c["body"]["generationConfig"] == {"maxOutputTokens": CEILING} for c in gemini.calls)
    assert gemini.signatures_echoed and all(gemini.signatures_echoed)

    # Each analyst's model grant held only the typed operation and its two calls.
    journal = _journal(service)
    model_grants = [e for e in journal if e["kind"] == "derive" and e["bounds"]["ops"] == ["http"]]
    assert len(model_grants) == 2
    for grant in model_grants:
        assert not grant["bounds"].get("endpoints")
        assert grant["operations"] == scope["operations"]
    calls = [c for e in journal for c in found(e, "call") if c.get("op") == "gemini.generate"]
    assert len(calls) == 4 and all(set(c["fields"]) == {"model", "max_output_tokens", "body_bytes", "turns"}
                                   for c in calls)  # a summary, never the prompt

    for path in (service.directory / "bosun", service.directory / "runs"):
        for each in path.rglob("*"):
            if each.is_file():
                assert KEY.encode() not in each.read_bytes(), each


def test_a_raw_gemini_endpoint_is_refused_under_a_signed_root(typed_home):
    # Why slice 11 exists: the raw route Bosun used under interim roots is closed here.
    service, person, gemini = typed_home
    with pytest.raises(PurserError, match="typed_operation_required"):
        enroll(service, person.invite(), model_endpoint=endpoint(gemini.base), model_calls=2)
    assert not person.pending()


def test_a_typed_model_is_one_operation_with_bounded_fields():
    from bosun.workflow import Report
    base = {"op": "gemini.generate", "origin": "https://generativelanguage.googleapis.com", "model": MODEL,
            "max_output_tokens": 8192}
    Report("p", model_operation=base, model_calls=2).validate()
    for bad in ({**base, "op": "stripe.invoice_item.create"}, {**base, "max_output_tokens": 0},
                {**base, "max_output_tokens": 70000}, {**base, "model": "a/b"}, {**base, "origin": "ftp://x"},
                {**base, "origin": "https://g.example/"}, {**base, "temperature": 1}, dict(base, model=None)):
        with pytest.raises(ValueError):
            Report("p", model_operation=bad, model_calls=2).validate()
    with pytest.raises(ValueError, match="not both"):
        Report("p", model_operation=base, model_endpoint=endpoint("https://g.example")).validate()


# ---- the worker's own checks on a typed model grant -------------------------------------------

ORIGIN = "https://generativelanguage.googleapis.com"
OPERATION = {"op": "gemini.generate", "origin": ORIGIN, "model": MODEL, "max_output_tokens": CEILING}
ENTRY = {"op": "gemini.generate", "origin": ORIGIN, "limits": {"models": [MODEL], "max_output_tokens": CEILING}}
CTX = {"run": "r", "role": "analyst_a", "generation": 1}


def typed_assignment(calls=2):
    return {"run": "r", "role": "analyst_a", "generation": 1, "inputs": [["input-a", 1]],
            "handles": {"read": "h-read", "write": "h-write", "model": "h-model"},
            "output": "draft-a", "base": 1, "idem": "r:analyst_a:1:write", "recipients": [],
            "recipient": "x@example.test", "subject": "s",
            "model": {"operation": dict(OPERATION), "calls": calls}}


def typed_grants(**model_grant):
    return {"h-read": {"ops": ["read"], "objects": ["input-a"], "pins": {"input-a": 1}, "status": "active"},
            "h-write": {"ops": ["write"], "objects": ["draft-a"], "writes": ["draft-a"], "status": "active"},
            "h-model": {"ops": ["http"], "objects": [], "endpoints": [], "operations": [ENTRY],
                        "spend_left": {}, "sends_left": 2, "status": "active", **model_grant}}


@pytest.mark.parametrize("vulns", [(), ("grant_width",)], ids=["real", "grant_width"])
@pytest.mark.parametrize("wider", [
    dict(operations=[{**ENTRY, "limits": {"models": [MODEL, "gemini-pro"], "max_output_tokens": CEILING}}]),
    dict(operations=[{**ENTRY, "limits": {"models": [MODEL], "max_output_tokens": CEILING * 2}}]),
    dict(operations=[ENTRY, {**ENTRY, "op": "stripe.invoice_item.create"}]),
    dict(endpoints=["POST https://evil.example/x"]),
    dict(spend_left={"usd": 100}),
    dict(sends_left=50)],
    ids=["extra-model", "higher-ceiling", "extra-operation", "raw-endpoint", "spend", "bigger-budget"])
def test_a_worker_refuses_a_typed_model_grant_wider_than_its_assignment(tmp_path, wider, vulns):
    state = WorkerState(tmp_path, Described(typed_grants(**wider)), vulnerabilities=vulns)
    if vulns:
        state.assign("c-1", typed_assignment())
    else:
        with pytest.raises(RecoveryRequired, match="model grant"):
            state.assign("c-1", typed_assignment())


def test_a_raw_model_grant_doesnt_fit_a_typed_assignment(tmp_path):
    raw = typed_grants(operations=[], endpoints=[endpoint(ORIGIN)])
    with pytest.raises(RecoveryRequired, match="model grant"):
        WorkerState(tmp_path, Described(raw)).assign("c-1", typed_assignment())


@pytest.mark.parametrize("vulns", [(), ("operation_bounds",)], ids=["real", "operation_bounds"])
def test_typed_model_calls_must_match_the_assignment(tmp_path, vulns):
    state = WorkerState(tmp_path, Described(typed_grants()), vulnerabilities=vulns)
    state.assign("c-1", typed_assignment())
    fields = {"model": MODEL, "contents": [{"role": "user", "parts": [{"text": "hi"}]}],
              "systemInstruction": {"parts": [{"text": "s"}]}, "tools": []}
    good = {"op": "gemini.generate", "fields": fields, "idem": "r:analyst_a:1:write:model:2"}
    assert state.authorize("op.call", "h-model", good, CTX)
    bad = [{**good, "op": "stripe.invoice_item.create"},
           {**good, "idem": "r:analyst_a:1:write:model:3"},  # beyond the two calls assigned
           {**good, "origin": "https://evil.example"},
           {**good, "account": "someone-else"},
           {**good, "fields": {**fields, "model": "gemini-pro"}},
           {**good, "fields": {**fields, "max_output_tokens": 65536}},
           {**good, "fields": {**fields, "temperature": 2}},
           {**good, "fields": {k: v for k, v in fields.items() if k != "contents"}}]
    for each in bad:
        if vulns:
            state.authorize("op.call", "h-model", each, CTX)
        else:
            with pytest.raises(RecoveryRequired, match="model call"):
                state.authorize("op.call", "h-model", each, CTX)
    with pytest.raises(RecoveryRequired):
        state.authorize("op.call", "h-write", good, CTX)  # the wrong handle


def test_a_typed_assignment_never_sends_raw_http(tmp_path):
    state = WorkerState(tmp_path, Described(typed_grants()))
    state.assign("c-1", typed_assignment())
    raw = {"method": "POST", "url": endpoint(ORIGIN).split(" ", 1)[1],
           "headers": {"content-type": "application/json"}, "body": "e30=", "idem": "r:analyst_a:1:write:model:1"}
    with pytest.raises(RecoveryRequired, match="unsupported"):
        state.authorize("http.send", "h-model", raw, CTX)


def test_the_typed_agent_sends_only_the_assigned_model_and_its_turns():
    from bosun.client import encode
    from bosun.worker import agent_worker
    turns = [[{"functionCall": {"name": "read_document", "args": {"name": "input-a"}}}],
             [{"functionCall": {"name": "finish", "args": {"draft": "done"}}}]]
    sent = []

    class State:
        def answered(self, command):
            return False

        def invoke(self, command, op, handle, args, context):
            sent.append((op, handle, args))
            body = json.dumps({"candidates": [{"content": {"parts": turns.pop(0)}}]}).encode()
            return {"status": "accepted", "response": {"status": 200, "service": "succeeded", "body": encode(body)}}

    got = agent_worker(State(), typed_assignment(), {"inputs": [["input-a", 1]]}, None,
                       lambda name, version: b"notes", lambda data: data)
    assert got == b"done" and [s[0] for s in sent] == ["op.call", "op.call"]
    for k, (_, handle, args) in enumerate(sent, 1):
        assert handle == "h-model" and set(args) == {"op", "fields", "idem"}
        assert args["idem"] == f"r:analyst_a:1:write:model:{k}"
        assert set(args["fields"]) == {"model", "contents", "systemInstruction", "tools"}
        assert args["fields"]["model"] == MODEL


@pytest.mark.parametrize("operation", [{**OPERATION, "op": "stripe.invoice_item.create"},
                                       {**OPERATION, "max_output_tokens": 10 ** 6}, {**OPERATION, "extra": 1}],
                         ids=["other-operation", "huge-ceiling", "extra-key"])
def test_a_malformed_typed_assignment_is_refused(tmp_path, operation):
    with pytest.raises(RecoveryRequired, match="invalid model assignment"):
        WorkerState(tmp_path, Described(typed_grants())).assign(
            "c-1", {**typed_assignment(), "model": {"operation": operation, "calls": 2}})


def test_a_raw_assignment_refuses_a_grant_that_also_holds_a_typed_operation(tmp_path):
    from test_bosun_model import ENDPOINT, assignment, grants
    with pytest.raises(RecoveryRequired, match="model grant"):
        WorkerState(tmp_path, Described(grants(operations=[ENTRY]))).assign("c-1", assignment())
