"""Durable SDK/MCP authority adoption; all identities/state are synthetic."""
import copy
import json
import os
import sys
from pathlib import Path

import pytest
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk"))
from purser_client import AccessSession, Identity, Outcome, ReplyLost, default_access_path
from purser_client import access as module
from purser_mcp import PurserMCP

SCOPE = {"ops": ["read", "send"], "budget": 2, "expires_in": 300, "recipients": ["a@b.test"]}


class Fake:
    def __init__(self):
        self.handle = "h_original"
        self.requests, self.calls = {}, []
        self.lost = False

    def request_root(self, person, scope, *, idem):
        self.calls.append(("request", idem))
        value = self.requests.setdefault(idem, {"request": "root-" + idem, "person": person,
            "requester": "agent", "status": "pending", "scope": scope})
        if self.lost:
            self.lost = False
            raise ReplyLost("root.request", idem, "synthetic loss")
        return copy.deepcopy(value)

    def root_status(self, request):
        return copy.deepcopy(next(v for v in self.requests.values() if v["request"] == request))

    def approve(self, idem="request", status="active"):
        self.requests[idem].update(status="approved", handle="h_" + idem,
                                   grant="g-" + idem, root="g-owner-" + idem, grant_status=status)

    def mail(self, **kwargs):
        raise AssertionError("effect sent without durable state")

    def outcome_of(self, idem, *, handle):
        return None


def identity(**kw):
    fields = dict(address="127.0.0.1:1234", fingerprint="ab" * 32, peer="agent", key=b"k" * 32,
                  grant={"handle": "h_original"})
    return Identity(**{**fields, **kw})


def session(tmp_path, client=None, vulns=(), **kwargs):
    return AccessSession(client or Fake(), identity(**kwargs), tmp_path / "access.json", "task",
                         vulnerabilities=vulns)


def ask(s, idem="request"):
    return s.request("matt", SCOPE, idem=idem)["request"]


def test_lost_request_reply_and_restart_keep_the_same_request_without_adopting(tmp_path):
    c = Fake()
    c.lost = True
    with session(tmp_path, c) as s:
        with pytest.raises(ReplyLost):
            ask(s)
        assert json.loads(s.path.read_text())["requests"]["request"]["request"] is None
    with session(tmp_path, c) as s:
        rid = ask(s)
        assert rid == "root-request" and len(c.requests) == 1
        assert s.status(rid)["status"] == "pending" and c.handle == "h_original"
        c.approve()
        assert "handle" not in json.dumps(s.status(rid))
        assert c.handle == "h_original"
        assert s.adopt(rid)["adopted"] and c.handle == "h_request"
    c.handle = "h_original"
    with session(tmp_path, c):
        assert c.handle == "h_request"


@pytest.mark.parametrize("vuln", [None, "access_status_adopts"])
def test_observing_approval_never_selects_authority(tmp_path, vuln):
    c = Fake()
    with session(tmp_path, c, (vuln,) if vuln else ()) as s:
        rid = ask(s)
        c.approve()
        s.status(rid)
        assert (c.handle != "h_original") is bool(vuln)


@pytest.mark.parametrize("status", ["pending", "declined", "expired", "revoked", "ancestor_revoked"])
def test_only_a_fresh_approved_active_grant_can_be_adopted(tmp_path, status):
    c = Fake()
    with session(tmp_path, c) as s:
        rid = ask(s)
        if status in ("pending", "declined", "expired"):
            c.requests["request"]["status"] = status
        else:
            c.approve(status=status)
        before = s.path.read_bytes()
        with pytest.raises(ValueError, match="currently active"):
            s.adopt(rid)
        assert s.path.read_bytes() == before and c.handle == "h_original"


@pytest.mark.parametrize("vuln", [None, "access_adopt_inactive"])
def test_revoke_between_status_and_adopt_is_checked_again(tmp_path, vuln):
    c = Fake()
    with session(tmp_path, c, (vuln,) if vuln else ()) as s:
        rid = ask(s)
        c.approve()
        assert s.status(rid)["grant_status"] == "active"
        c.approve(status="revoked")
        if vuln:
            assert s.adopt(rid)["adopted"]
        else:
            with pytest.raises(ValueError):
                s.adopt(rid)
        assert (c.handle != "h_original") is bool(vuln)


@pytest.mark.parametrize("vuln", [None, "access_unrequested_adoption"])
def test_a_different_tasks_request_is_not_adopted(tmp_path, vuln):
    c = Fake()
    c.request_root("matt", SCOPE, idem="other-task")
    c.approve("other-task")
    with session(tmp_path, c, (vuln,) if vuln else ()) as s:
        if vuln:
            s.adopt("root-other-task")
        else:
            with pytest.raises(ValueError, match="unknown access request"):
                s.adopt("root-other-task")
        assert (c.handle != "h_original") is bool(vuln)


@pytest.mark.parametrize("field,value", [("key", b"z" * 32), ("peer", "other"), ("fingerprint", "cd" * 32)])
@pytest.mark.parametrize("vuln", [None, "access_unbound_state"])
def test_saved_state_cannot_cross_an_identity_or_gateway(tmp_path, field, value, vuln):
    with session(tmp_path):
        pass
    if vuln:
        with session(tmp_path, vulns=(vuln,), **{field: value}):
            pass
    else:
        with pytest.raises(ValueError, match="another identity"):
            session(tmp_path, **{field: value})


@pytest.mark.parametrize("vuln", [None, "access_newer_state"])
def test_exactly_next_schema_is_refused_without_rewriting_it(tmp_path, vuln):
    with session(tmp_path) as s:
        path = s.path
    value = json.loads(path.read_text())
    value["schema"] = module.SCHEMA + 1
    path.write_text(json.dumps(value))
    before = path.read_bytes()
    if vuln:
        with session(tmp_path, vulns=(vuln,)):
            pass
    else:
        with pytest.raises(ValueError, match="unsupported access schema"):
            session(tmp_path)
    assert path.read_bytes() == before


@pytest.mark.parametrize("vuln", [None, "access_unlocked_state"])
def test_a_second_writer_cannot_race_the_task_state(tmp_path, vuln):
    with session(tmp_path) as first:
        if vuln:
            with session(tmp_path, vulns=(vuln,)):
                pass
        else:
            with pytest.raises(ValueError, match="already in use"):
                session(tmp_path)
        assert first.lock is not None
    # Kernel lock is released on close; no stale lock-file deletion needed.
    with session(tmp_path):
        pass


@pytest.mark.parametrize("vuln", [None, "access_public_state"])
def test_state_and_lock_do_not_expose_handles_to_other_users(tmp_path, vuln):
    with session(tmp_path, vulns=(vuln,) if vuln else ()) as s:
        assert bool(s.path.stat().st_mode & 0o077) is bool(vuln)
        assert not (tmp_path / "access.json.lock").stat().st_mode & 0o077


@pytest.mark.parametrize("vuln", [None, "access_rebind_operations", "access_volatile_operations"])
def test_mutations_keep_their_old_authority_after_restart_and_adoption(tmp_path, vuln):
    c = Fake()
    with session(tmp_path, c, (vuln,) if vuln else ()) as s:
        assert s.bind("effect", "http.send") == "h_original"
    with session(tmp_path, c, (vuln,) if vuln else ()) as s:
        rid = ask(s)
        c.approve()
        s.adopt(rid)
        assert (s.bind("effect", "http.send") == "h_original") is not bool(vuln)
        assert s.bind("new-effect", "http.send") == "h_request"


@pytest.mark.parametrize("vuln", [None, "access_nonatomic_state"])
def test_failed_persistence_preserves_old_state_and_poisoned_session_never_sends(tmp_path, monkeypatch, vuln):
    c = Fake()
    with session(tmp_path, c, (vuln,) if vuln else ()) as s:
        before = s.path.read_bytes()
        with monkeypatch.context() as m:
            m.setattr(module.os, "fsync", lambda fd: (_ for _ in ()).throw(OSError("synthetic disk failure")))
            with pytest.raises(OSError):
                ask(s)
        assert (s.path.read_bytes() == before) is not bool(vuln)
        assert c.calls == []
        with pytest.raises(ValueError, match="restart"):
            ask(s)
        assert c.calls == []


def test_request_id_reuse_and_wrong_reply_fail_closed(tmp_path):
    c = Fake()
    with session(tmp_path, c) as s:
        rid = ask(s)
        with pytest.raises(ValueError, match="different scope"):
            s.request("matt", {**SCOPE, "budget": 3}, idem="request")
        c.requests["request"]["requester"] = "other"
        with pytest.raises(ValueError, match="does not match"):
            s.status(rid)
        assert c.handle == "h_original"


@pytest.mark.parametrize("vuln", [None, "access_handles_in_output"])
def test_access_metadata_never_contains_the_issued_handle(tmp_path, vuln):
    c = Fake()
    with session(tmp_path, c, (vuln,) if vuln else ()) as s:
        rid = ask(s)
        c.approve()
        assert ("h_request" in json.dumps(s.status(rid))) is bool(vuln)
        assert ("h_request" in json.dumps(s.adopt(rid))) is bool(vuln)


def test_failure_after_the_request_reply_is_recoverable_without_duplicating_it(tmp_path, monkeypatch):
    c = Fake()
    with session(tmp_path, c) as s:
        original = s._save
        calls = []

        def fail_collection(value):
            calls.append(value)
            if len(calls) == 2:
                raise OSError("synthetic collection failure")
            original(value)

        with monkeypatch.context() as m:
            m.setattr(s, "_save", fail_collection)
            with pytest.raises(OSError):
                ask(s)
        assert len(c.requests) == 1
    with session(tmp_path, c) as s:
        assert ask(s) == "root-request" and len(c.requests) == 1


def test_status_is_read_only_and_approval_binding_survives_adoption(tmp_path):
    c = Fake()
    with session(tmp_path, c) as s:
        rid = ask(s)
        c.approve()
        before = s.path.read_bytes()
        s.status(rid)
        assert s.path.read_bytes() == before
        assert s.bind("approval-command", "approval.request") == "h_original"
        s.remember_approval("a_1", "approval-command")
        s.adopt(rid)
        assert s.bind("approved-effect", "mail.send", handle=s.approval_handle("a_1")) == "h_original"
    with session(tmp_path, c) as s:
        assert s.approval_handle("a_1") == "h_original"


@pytest.mark.parametrize("bad", [None, "", 3, {}])
def test_invalid_request_reference_is_refused_locally(tmp_path, bad):
    with session(tmp_path) as s:
        with pytest.raises(ValueError, match="unknown access request"):
            s.status(bad)


def test_state_paths_do_not_use_task_names_as_paths_and_other_tasks_are_refused(tmp_path):
    path = default_access_path(tmp_path / "agent.json", "..").name
    assert path.startswith("agent.json.access-") and path.endswith(".json")
    with session(tmp_path):
        pass
    with pytest.raises(ValueError, match="another identity"):
        AccessSession(Fake(), identity(), tmp_path / "access.json", "different")


@pytest.mark.parametrize("which", ["access.json", "access.json.lock"])
def test_symlinks_are_refused_without_touching_the_target(tmp_path, which):
    target = tmp_path / "target"
    target.write_text("not state")
    (tmp_path / which).symlink_to(target)
    with pytest.raises(ValueError, match="symlink"):
        session(tmp_path)
    assert target.read_text() == "not state"


def test_mcp_state_failure_prevents_the_effect_wire_call(tmp_path, monkeypatch):
    c = Fake()
    with session(tmp_path, c) as access:
        mcp = PurserMCP(c, "task", access=access)
        monkeypatch.setattr(access, "_save", lambda _: (_ for _ in ()).throw(OSError("disk full")))
        out = mcp.call_tool("send_mail", {"to": ["a@b.test"], "subject": "s", "body": "b"})
        assert out["isError"] and "disk full" in out["content"][0]["text"]
        assert c.calls == []


@pytest.mark.parametrize("command", ["request-root", "invite-client"])
def test_person_cli_uses_only_the_paired_identity_and_never_prints_a_handle(tmp_path, monkeypatch, capsys, command):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "device"))
    import purser_person
    saved = tmp_path / "person.json"
    saved.write_text(json.dumps({"peer": "matt"}))
    calls = []

    class Gateway:
        def call(self, op, *args, **kwargs):
            calls.append((op, args, kwargs))
            if op == "root.mine":
                return {"ok": True, "result": {"grants": [{"grant": "g-1", "handle": "h_PRIVATE", "ops": ["derive"]}]}}
            return {"ok": True, "result": {"request": "root-1", "status": "pending", "handle": "h_PRIVATE"}}

    monkeypatch.setattr(purser_person, "STATE", saved)
    monkeypatch.setattr(purser_person, "Device", lambda state: SimpleNamespace(state=state, gateway=Gateway()))
    if command == "request-root":
        scope = tmp_path / "scope.json"
        scope.write_text(json.dumps(SCOPE))
        extra = ["--scope", str(scope), "--idem", "r1"]
    else:
        extra = ["--grant", "g-1", "--name", "new-client", "--expires-in", "300", "--idem", "i1"]
    monkeypatch.setattr(sys, "argv", ["purser_person.py", command, *extra])
    purser_person.main()
    assert "h_PRIVATE" not in capsys.readouterr().out
    if command == "request-root":
        assert calls == [("root.request", (), {"person": "matt", "scope": SCOPE, "idem": "r1"})]
    else:
        assert calls[-1][0] == "agent.invite" and calls[-1][2]["ops"] == []
        assert all(calls[-1][2][name] == [] for name in ["objects", "recipients", "endpoints", "accounts", "writes"])


def test_mcp_approval_status_and_effect_keep_the_original_handle(tmp_path):
    class Approvals(Fake):
        def request_approval(self, op, args, *, idem, handle):
            assert handle == "h_original"
            return {"approval": "a_1", "expires_in": 300}

        def approval_status(self, approval, *, handle):
            assert handle == "h_original"
            return "approved"

        def mail(self, **args):
            assert args["handle"] == "h_original"
            return Outcome("accepted")

    c = Approvals()
    with session(tmp_path, c) as s:
        mcp = PurserMCP(c, "task", access=s)
        args = {"to": ["a@b.test"], "subject": "s", "body": "b"}
        assert not mcp.call_tool("request_approval", {"op": "send_mail", "args": args})["isError"]
        rid = ask(s)
        c.approve()
        s.adopt(rid)
        assert not mcp.call_tool("approval_status", {"approval": "a_1"})["isError"]
        assert not mcp.call_tool("send_mail", {**args, "approval": "a_1"})["isError"]


@pytest.mark.parametrize("vuln", [None, "access_lookup_every_handle"])
@pytest.mark.parametrize("initial_ops", [[], ["send"]])
def test_new_ids_are_looked_up_only_where_unrecorded_work_can_be(tmp_path, vuln, initial_ops):
    # Every lookup miss is a journaled denial. Work under adopted handles is
    # always bound first, so only an initial handle that could act is consulted.
    class Lookups(Fake):
        def __init__(self):
            super().__init__()
            self.lookups = []

        def describe(self, *, handle):
            assert handle == "h_original"
            return {"ops": initial_ops}

        def outcome_of(self, idem, *, handle):
            self.lookups.append(handle)
            return None

    c = Lookups()
    with session(tmp_path, c, (vuln,) if vuln else ()) as s:
        for n in range(2):
            rid = ask(s, f"r{n}")
            c.approve(f"r{n}")
            s.adopt(rid)
        assert s.bind("new", "mail.send") == "h_r1"
        assert s.bind("new", "mail.send") == "h_r1"  # bound: never looked up again
    assert c.lookups == (["h_original", "h_r0"] if vuln else ["h_original"] if initial_ops else [])


def test_an_unreadable_initial_handle_is_still_looked_up(tmp_path):
    class Unreadable(Fake):
        def __init__(self):
            super().__init__()
            self.lookups = []

        def describe(self, *, handle):
            raise ReplyLost("handle.describe", None, "synthetic loss")

        def outcome_of(self, idem, *, handle):
            self.lookups.append(handle)
            return Outcome("accepted", "d-1", None) if handle == "h_original" else None

    c = Unreadable()
    with session(tmp_path, c) as s:
        rid = ask(s)
        c.approve()
        s.adopt(rid)
        assert s.bind("old-work", "mail.send") == "h_original"  # unknown is never assumed empty
    assert c.lookups == ["h_original"]
