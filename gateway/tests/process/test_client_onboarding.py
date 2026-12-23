"""Signed client onboarding via stdio/device: independent provider/state evidence."""
import base64
import json
import os
import signal
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from test_root_requests_service import configured, pair, ok
from test_service import Running, Client, WebService, enroll
from test_pairing import purser_person, decide_on_device
from test_mcp import McpClient
from purser_client import AccessSession, default_access_path


@pytest.fixture
def onboard(tmp_path):
    state = tmp_path / "service"
    api = WebService()
    configured(state, origins=[api.origin])
    s = Running(state).start()
    clients = []
    try:
        device, passkey = pair(s)
        parent = ok(purser_person.request_client_root(device, {
            "ops": ["read", "derive"], "objects": [], "budget": 0, "expires_in": 600}, "client-parent"))
        assert decide_on_device(device, passkey, parent["request"])["ok"]
        root = device.get("/grants", {})[1]["grants"][0]["grant"]
        invitation = ok(purser_person.invite_client(device, root, "onboard39", 500, "invite-client"))
        ident = enroll(s.gateway, code=invitation["code"], fingerprint=invitation["certificate_sha256"])
        path = tmp_path / "agent.json"
        ident.save(path)
        with Client.remote(ident) as client:
            assert client.describe()["ops"] == []
        change = s.ok("account.add", name="matt/api", kind="http", config={"origin": api.origin},
                      credential="Bearer synthetic-onboarding39", header="Authorization")
        assert decide_on_device(device, passkey, change["request"])["ok"]
        scope = {"ops": ["http"], "endpoints": [f"POST {api.origin}/"], "accounts": ["matt/api"],
                 "budget": 2, "expires_in": 300}

        def start(task="onboard", vulnerable=()):
            mc = McpClient(path, task=task, vulnerable=vulnerable)
            clients.append(mc)
            assert "result" in mc.rpc("initialize", {"protocolVersion": "2025-06-18"})
            return mc

        s.device, s.passkey, s.api = device, passkey, api
        s.scope, s.identity, s.identity_path = scope, ident, path
        s.start_mcp = start
        yield s
    finally:
        for mc in clients:
            if mc.proc.poll() is None:
                mc.close()
        api.close()
        s.stop()


def request(s, mc, repeat=0):
    shown, err = mc.tool("request_access", person="matt", scope=s.scope, repeat=repeat)
    assert not err, shown
    return shown["request"]


def approve(s, mc, repeat=0):
    rid = request(s, mc, repeat)
    assert decide_on_device(s.device, s.passkey, rid)["ok"]
    return rid


def test_client_requests_signs_observes_then_explicitly_adopts_and_survives_kill(onboard):
    s = onboard
    mc = s.start_mcp()
    assert mc.tool("purser_authority")[0]["ops"] == []
    rid = request(s, mc)
    assert request(s, mc) == rid
    assert mc.tool("access_status", request=rid)[0]["status"] == "pending"
    assert mc.tool("adopt_access", request=rid)[1]
    args = {"method": "POST", "url": s.api.origin + "/v1/things", "body": "{}"}
    assert mc.tool("http_request", **args)[1] and s.api.log == []
    assert decide_on_device(s.device, s.passkey, rid)["ok"]
    status, err = mc.tool("access_status", request=rid)
    assert not err and status["grant_status"] == "active"
    assert mc.tool("purser_authority")[0]["ops"] == []  # observation never adopts
    assert mc.tool("adopt_access", request=rid)[0]["adopted"]
    # Use fresh content: the denied operation above remains bound to its original authority.
    args["body"] = '{"approved":true}'
    out, err = mc.tool("http_request", **args)
    assert not err and out["status"] == "accepted" and len(s.api.log) == 1
    assert s.api.log[0]["headers"]["authorization"] == "Bearer synthetic-onboarding39"
    assert not any(secret in "".join(mc.seen) for secret in
                   (s.identity.handle, "h_", "synthetic-onboarding39", "session_key"))
    mc.proc.send_signal(signal.SIGKILL)
    mc.proc.wait(10)
    again = s.start_mcp()
    assert again.tool("purser_authority")[0]["ops"] == ["http"]
    assert again.tool("http_request", **args)[0]["operation_id"] == out["operation_id"]
    assert len(s.api.log) == 1
    assert again.tool("check_outcome", operation_id=out["operation_id"])[0]["status"] == "accepted"
    with sqlite3.connect(s.state / "broker.db") as db:
        assert db.execute("SELECT COUNT(*) FROM root_requests WHERE requester='onboard39'").fetchone()[0] == 1
        assert db.execute("SELECT SUM(spent),SUM(reserved) FROM pools").fetchone() == (1, 0)


@pytest.mark.parametrize("vuln", [None, "access_rebind_operations"])
def test_adopting_new_authority_never_repeats_an_old_effect(onboard, vuln):
    s = onboard
    flags = (vuln,) if vuln else ()
    mc = s.start_mcp(vulnerable=flags)
    rid = approve(s, mc)
    assert mc.tool("adopt_access", request=rid)[0]["adopted"]
    args = {"method": "POST", "url": s.api.origin + "/v1/things", "body": "{}"}
    first, err = mc.tool("http_request", **args)
    assert not err
    mc.close()
    mc = s.start_mcp(vulnerable=flags)
    rid2 = approve(s, mc, 1)
    assert rid2 != rid
    assert mc.tool("adopt_access", request=rid2)[0]["adopted"]
    second, err = mc.tool("http_request", **args)
    assert not err and first["operation_id"] == second["operation_id"]
    assert len(s.api.log) == (2 if vuln else 1)


@pytest.mark.parametrize("vuln", [None, "access_skip_prior_lookup"])
def test_completed_work_from_the_stateless_frontend_is_found_under_its_old_root(onboard, vuln):
    from purser_mcp import PurserMCP
    s = onboard
    # An old frontend had no task-state file. Its last completed operation is
    # in the gateway journal; use the same stable content ID as that frontend.
    with Client.remote(s.identity) as c:
        rid = c.request_root("matt", s.scope, idem="legacy-root")["request"]
        assert decide_on_device(s.device, s.passkey, rid)["ok"]
        raw = c.root_status(rid)
        c.handle = raw["handle"]
        s.identity.grant = {"handle": raw["handle"]}
        s.identity.save(s.identity_path)
        args = {"method": "POST", "url": s.api.origin + "/v1/things", "body": "{}"}
        original = PurserMCP(c, "onboard").call_tool("http_request", args)
        assert not original["isError"] and len(s.api.log) == 1
    mc = s.start_mcp(vulnerable=(vuln,) if vuln else ())
    rid = approve(s, mc)
    assert mc.tool("adopt_access", request=rid)[0]["adopted"]
    assert not mc.tool("http_request", **args)[1]
    assert len(s.api.log) == (2 if vuln else 1)


def test_uncertain_effect_keeps_its_reservation_and_identity_across_adoption_and_restart(onboard):
    s = onboard
    # Timeout after the synthetic provider accepted the request. No reconciler
    # runs, and the account has no idempotent-resend declaration.
    s.stop()
    s.args += ["--http-timeout", "0.05"]
    s.start()
    s.identity.address = s.gateway
    s.identity.save(s.identity_path)
    s.device.state["gateway"] = s.gateway
    s.device.gateway = purser_person.Gateway(s.device.state)
    s.api.slow_seconds = 0.4
    mc = s.start_mcp()
    rid = approve(s, mc)
    assert mc.tool("adopt_access", request=rid)[0]["adopted"]
    args = {"method": "POST", "url": s.api.origin + "/slow/effect", "body": "{}"}
    first, err = mc.tool("http_request", **args)
    assert not err and first["status"] == "uncertain" and len(s.api.log) == 1
    with sqlite3.connect(s.state / "broker.db") as db:
        held = db.execute("SELECT decision,root FROM sends WHERE status='uncertain'").fetchone()
        assert held is not None
    mc.proc.kill()
    mc.proc.wait(10)
    mc = s.start_mcp()
    second = approve(s, mc, 1)
    assert mc.tool("adopt_access", request=second)[0]["adopted"]
    again, err = mc.tool("http_request", **args)
    assert not err and again["status"] == "uncertain" and again["operation_id"] == first["operation_id"]
    assert len(s.api.log) == 1
    with sqlite3.connect(s.state / "broker.db") as db:
        assert db.execute("SELECT decision,root FROM sends WHERE status='uncertain'").fetchone() == held
        assert db.execute("SELECT SUM(reserved),SUM(spent) FROM pools").fetchone() == (1, 0)


def test_revocation_never_falls_back_or_renews_and_old_outcomes_stay_visible(onboard):
    s = onboard
    mc = s.start_mcp()
    rid = approve(s, mc)
    adopted, err = mc.tool("adopt_access", request=rid)
    assert not err
    first, err = mc.tool("http_request", method="POST", url=s.api.origin + "/v1/things", body="{}")
    assert not err
    _, action = s.device.get("/action", {"action": "revoke_root", "target": adopted["root"]})
    assertion = s.passkey.to_wire(s.passkey.assert_(base64.urlsafe_b64decode(action["challenge"] + "==")))
    assert s.device.post("/act", {"nonce": action["nonce"], **assertion})[1]["ok"]
    assert mc.tool("access_status", request=rid)[0]["grant_status"] == "revoked"
    assert mc.tool("adopt_access", request=rid)[1]
    assert mc.tool("purser_authority")[0]["status"] == "revoked"
    denied, err = mc.tool("http_request", method="POST", url=s.api.origin + "/v1/things", body="fresh")
    assert err and denied["reason"] == "revoked" and len(s.api.log) == 1
    assert mc.tool("check_outcome", operation_id=first["operation_id"])[0]["status"] == "accepted"
    assert request(s, mc) == rid


def test_another_task_cannot_adopt_or_query_this_tasks_request(onboard):
    s = onboard
    first = s.start_mcp()
    rid = approve(s, first)
    other = s.start_mcp(task="another-task")
    assert other.tool("access_status", request=rid)[1]
    assert other.tool("adopt_access", request=rid)[1]
    assert other.tool("purser_authority")[0]["ops"] == []
    assert s.api.log == []


@pytest.mark.parametrize("vulnerable", [False, True])
def test_fresh_invitation_itself_carries_no_operations(onboard, vulnerable):
    s = onboard
    inv = ok(purser_person.invite_client(s.device, s.device.get("/grants", {})[1]["grants"][0]["grant"],
            "second39", 300, "second-client", vulnerabilities=("client_invite_authority",) if vulnerable else ()))
    ident = enroll(s.gateway, code=inv["code"], fingerprint=inv["certificate_sha256"])
    with Client.remote(ident) as c:
        assert bool(c.describe()["ops"]) is vulnerable
    assert s.api.log == []


def test_a_model_can_ask_for_a_typed_operation_and_read_what_it_was_given(onboard):
    """Step 62: every scope field the gateway takes, asked for through the tool, signed on the
    device, then shown back. GitHub itself is never contacted: the call is refused first."""
    s = onboard
    config = json.loads((s.state / "service.json").read_text())
    caps = config["root_request_caps"]
    caps["spend"] = {"usd": 1000}
    for envelope in caps.get("envelopes", {}).values():
        envelope["endpoints"] = envelope.get("endpoints", []) + ["POST https://api.github.com/repos/me/"]
    s.args = ["--remote-port", s.gateway.split(":")[1]]  # the enrolled agent keeps its address
    s.stop()
    (s.state / "service.json").write_text(json.dumps(config))
    s.start()
    typed = {"op": "github.issue.create", "origin": "https://api.github.com", "limits": {"repos": ["me/notes"]}}
    s.scope = {"ops": ["http", "read"], "budget": 2, "expires_in": 300, "operations": [typed],
               "spend": {"usd": 500}, "max_reads": 7}
    mc = s.start_mcp()
    tools = {t["name"]: t for t in mc.rpc("tools/list")["result"]["tools"]}
    offered = tools["request_access"]["inputSchema"]["properties"]["scope"]["properties"]
    assert set(s.scope) <= set(offered)
    rid = request(s, mc)
    shown = s.device.gateway.call("root.show", request=rid)["result"]["display"]
    assert "operation: open GitHub issues at https://api.github.com in me/notes" in shown
    assert decide_on_device(s.device, s.passkey, rid)["ok"]
    assert mc.tool("adopt_access", request=rid)[0]["adopted"]
    held = mc.tool("purser_authority")[0]
    assert held["operations"] == [typed] and held["spend_left"] == {"usd": 500} and held["reads_left"] == 7
    out, err = mc.tool("call_operation", op="github.issue.create", fields={"repo": "me/other", "title": "x"})
    assert err and out["reason"] == "out_of_scope"
