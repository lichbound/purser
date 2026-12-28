"""Explicit, durable adoption of person-signed authority for one enrolled task.

No enrollment, person signing, operator access or automatic renewal. One request is adopted
without being asked for: the first access a person picked as they connected this agent, once they
sign it (`first`), and only while the task has adopted nothing. The caller
supplies request/operation IDs. A bound operation keeps its original authority,
including after adoption of another grant and after a process crash.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile

from .client import Client, Identity, PurserError, Unavailable, _require_id, stable_id

SCHEMA = 1
VULNERABILITIES = frozenset({
    "access_status_adopts", "access_adopt_inactive", "access_unbound_state",
    "access_rebind_operations", "access_volatile_operations", "access_unlocked_state",
    "access_public_state", "access_newer_state", "access_unrequested_adoption",
    "access_nonatomic_state", "access_skip_prior_lookup", "access_handles_in_output",
    "access_lookup_every_handle",  # look up each new ID under every earlier handle (step 40)
})


class AccessInUse(ValueError):
    """Another process holds this task's state. It's free again when that process ends."""


def default_access_path(identity_path, task):
    stable_id(task)
    path = Path(identity_path)
    tag = hashlib.sha256(task.encode()).hexdigest()[:24]
    return path.with_name(path.name + ".access-" + tag + ".json")


def _private(fd):
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or info.st_mode & 0o077 or hasattr(os, "getuid") and info.st_uid != os.getuid()):
        raise ValueError("access state and lock must be owner-only regular files")


def _open(path, flags):
    if path.is_symlink():
        raise ValueError("access state cannot be a symlink")
    fd = os.open(path, flags | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        _private(fd)
    except BaseException:
        os.close(fd)
        raise
    return fd


class AccessSession:
    """One exclusive writer, private atomic JSON state, and no implicit adoption.

    ``client`` must belong to ``identity``. A standalone caller passes the same
    operation ID to bind() and its SDK mutation; MCP handles that explicitly.
    Keep this file for the lifetime of the task, including held/uncertain work.
    """

    def __init__(self, client: Client, identity: Identity, path, task: str, *, vulnerabilities=()):
        unknown = set(vulnerabilities) - VULNERABILITIES
        if unknown:
            raise ValueError("unknown access vulnerability")
        stable_id(task)
        self.client, self.path = client, Path(path)
        self.vulns = frozenset(vulnerabilities)
        self.failed, self.lock = False, None
        self.first_access = identity.first_access
        self._first_last = None  # its last answer, once that can't change
        self._first_done = False
        self._initial_mutates = None  # cached: could the initial handle have made effects?
        binding = {"fingerprint": identity.fingerprint, "peer": identity.peer,
                   "key_sha256": hashlib.sha256(identity.key).hexdigest(), "task": task}
        try:
            self.lock = _open(self.path.with_name(self.path.name + ".lock"), os.O_RDWR | os.O_CREAT)
            if "access_unlocked_state" not in self.vulns:
                self._lock()
            if self.path.exists() or self.path.is_symlink():
                fd = _open(self.path, os.O_RDONLY)
                with os.fdopen(fd) as source:
                    value = json.load(source)
                self._validate(value)
                if "access_unbound_state" not in self.vulns and (
                        value["binding"] != binding or value["initial_handle"] != identity.handle):
                    raise ValueError("access state belongs to another identity, gateway or task")
                self.state = value
            else:
                self._save({"schema": SCHEMA, "binding": binding,
                            "initial_handle": identity.handle, "adopted": None,
                            "history": [identity.handle], "requests": {}, "operations": {}})
            chosen = self.state["adopted"]
            self.client.handle = chosen["handle"] if chosen else self.state["initial_handle"]
        except BaseException:
            self.close()
            raise

    def _lock(self):
        # POSIX only: like identity files, owner-only checks refuse native Windows.
        try:
            import fcntl
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise AccessInUse("access state is already in use by another process") from exc

    def close(self):
        if self.lock is not None:
            os.close(self.lock)  # kernel releases the lock after close/crash; keep its inode
            self.lock = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _healthy(self):
        if self.lock is None or self.failed:
            raise ValueError("access state unavailable; restart before making further requests")

    def _validate(self, value):
        if not isinstance(value, dict) or set(value) != {
                "schema", "binding", "initial_handle", "adopted", "history", "requests", "operations"}:
            raise ValueError("invalid access state")
        if type(value["schema"]) is not int or value["schema"] != SCHEMA:
            if "access_newer_state" not in self.vulns:
                raise ValueError("unsupported access schema; use the matching newer client")
        if (not isinstance(value["binding"], dict) or not self._handle(value["initial_handle"])
                or not isinstance(value["requests"], dict) or not isinstance(value["operations"], dict)):
            raise ValueError("invalid access state")
        if (not isinstance(value["history"], list) or not value["history"]
                or any(not self._handle(h) for h in value["history"])
                or value["history"][0] != value["initial_handle"]):
            raise ValueError("invalid authority history")
        chosen = value["adopted"]
        if chosen is not None and (not isinstance(chosen, dict) or set(chosen) != {"request", "handle"}
                or not isinstance(chosen["request"], str) or not self._handle(chosen["handle"])):
            raise ValueError("invalid adopted authority")
        for idem, item in value["requests"].items():
            _require_id(idem)
            if (not isinstance(item, dict) or set(item) != {"person", "scope", "request"}
                    or not isinstance(item["person"], str) or not isinstance(item["scope"], dict)
                    or item["request"] is not None and not isinstance(item["request"], str)):
                raise ValueError("invalid saved access request")
        for idem, item in value["operations"].items():
            _require_id(idem)
            if (not isinstance(item, dict) or not {"kind", "handle"} <= set(item)
                    or set(item) - {"kind", "handle", "approval"}
                    or "approval" in item and not isinstance(item["approval"], str)
                    or not isinstance(item["kind"], str) or not self._handle(item["handle"])):
                raise ValueError("invalid saved operation binding")
        if chosen is not None and not any(r["request"] == chosen["request"] for r in value["requests"].values()):
            raise ValueError("adopted request is absent from this task")
        if chosen is not None and chosen["handle"] not in value["history"]:
            raise ValueError("adopted authority is absent from history")

    @staticmethod
    def _handle(value):
        return isinstance(value, str) and 0 < len(value) <= 512

    def _save(self, value):
        if self.failed:
            self._healthy()
        name = None
        try:
            if "access_nonatomic_state" in self.vulns:
                fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            else:
                fd, name = tempfile.mkstemp(prefix="." + self.path.name + ".", dir=self.path.parent)
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as target:
                json.dump(value, target, sort_keys=True, separators=(",", ":"), allow_nan=False)
                target.write("\n")
                target.flush()
                os.fsync(target.fileno())
            if name:
                os.replace(name, self.path)
                name = None
            if "access_public_state" in self.vulns:
                os.chmod(self.path, 0o644)
            if os.name != "nt":
                fd = os.open(self.path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
            self.state = value
        except BaseException:
            self.failed = True
            raise
        finally:
            if name:
                os.unlink(name)

    def _known(self, request):
        if not isinstance(request, str) or not request:
            raise ValueError("unknown access request for this task")
        found = next((v for v in self.state["requests"].values() if v["request"] == request), None)
        if found is None:
            raise ValueError("unknown access request for this task")
        return found

    def _result(self, request, raw):
        saved = self._known(request)
        if (raw.get("request") != request or raw.get("person") != saved["person"]
                or raw.get("requester") != self.state["binding"]["peer"]):
            raise ValueError("gateway reply does not match this task's access request")
        shown = {k: raw[k] for k in ("request", "person", "requester", "status", "scope",
                                    "grant", "root", "grant_status") if k in raw}
        if "access_handles_in_output" in self.vulns and "handle" in raw:
            shown["handle"] = raw["handle"]
        return shown

    def request(self, person, scope, *, idem):
        self._healthy()
        _require_id(idem)
        if not isinstance(person, str) or not isinstance(scope, dict):
            raise ValueError("access request needs a person and scope")
        item = {"person": person, "scope": copy.deepcopy(scope), "request": None}
        old = self.state["requests"].get(idem)
        if old is not None and (old["person"] != person or old["scope"] != scope):
            raise ValueError("access request ID reused with different scope")
        if old is None:
            value = copy.deepcopy(self.state)
            value["requests"][idem] = item
            self._save(value)  # intent before the wire, including a lost reply
        raw = self.client.request_root(person, scope, idem=idem)
        rid = raw.get("request")
        if not isinstance(rid, str) or not rid or old and old["request"] not in (None, rid):
            raise ValueError("gateway reply does not match this task's access request")
        value = copy.deepcopy(self.state)
        value["requests"][idem]["request"] = rid
        self._save(value)
        return self._result(rid, raw)

    def status(self, request):
        self._healthy()
        self._known(request)
        raw = self.client.root_status(request)
        shown = self._result(request, raw)
        if "access_status_adopts" in self.vulns and raw.get("handle"):
            self.client.handle = raw["handle"]
        return shown

    def adopt(self, request):
        self._healthy()
        if "access_unrequested_adoption" not in self.vulns:
            self._known(request)
        raw = self.client.root_status(request)  # a fresh authoritative answer, never cached approval
        if "access_unrequested_adoption" in self.vulns:
            value = copy.deepcopy(self.state)
            value["requests"]["vulnerable-adopt"] = {"person": raw["person"], "scope": raw["scope"], "request": request}
            self._save(value)
        shown = self._result(request, raw)
        if (raw.get("status") != "approved" or not self._handle(raw.get("handle"))
                or raw.get("grant_status") != "active" and "access_adopt_inactive" not in self.vulns):
            raise ValueError("access must be approved and currently active before adoption")
        value = copy.deepcopy(self.state)
        value["adopted"] = {"request": request, "handle": raw["handle"]}
        if raw["handle"] not in value["history"]:
            value["history"].append(raw["handle"])
        self._save(value)  # persist before changing authority in memory
        self.client.handle = raw["handle"]
        return {**shown, "adopted": True}

    def first(self) -> dict | None:
        """The first access picked for this agent (D36(5)): its status, adopting it once it is approved
        and active. The person chose it and signed exactly it, so nobody is asked again. Only while this
        task has adopted nothing; None when there is nothing (more) to wait for."""
        self._healthy()
        if self.first_access is None or self._first_done:
            return self._first_last
        if self.state["adopted"] is not None:
            self._first_done = True
            return None
        f = self.first_access
        try:
            shown = self.request(f["person"], f["scope"], idem=f["idem"])  # the same request, however often asked
        except Unavailable:
            raise
        except PurserError:  # refused for good, such as a document unshared since: don't keep asking
            self._first_done = True
            raise
        if shown["status"] == "approved" and shown.get("grant_status") == "active":
            shown = self.adopt(shown["request"])
        self._first_done = shown["status"] != "pending"
        self._first_last = shown if self._first_done else None
        return shown

    def bind(self, idem, kind, *, handle=None):
        """Reserve a mutation's handle before its first wire attempt; never change it."""
        self._healthy()
        _require_id(idem)
        old = self.state["operations"].get(idem)
        if old and old["kind"] != kind:
            raise ValueError("operation ID reused for another operation")
        if old and "access_rebind_operations" not in self.vulns:
            return old["handle"]
        selected = handle or self.client.handle
        if old is None and "access_skip_prior_lookup" not in self.vulns:
            # Every mutation this session makes is bound here before the wire, so
            # only the initial handle can hold unrecorded work: the stateless
            # frontend's. Each miss is a journaled denial, so look nowhere else.
            earlier = (self.state["history"] if "access_lookup_every_handle" in self.vulns else
                       [self.state["initial_handle"]] if self._initial_may_hold_work() else [])
            for previous in earlier:
                if previous != selected and self.client.outcome_of(idem, handle=previous) is not None:
                    selected = previous
                    break  # preserves work made by the pre-state MCP frontend
        if not self._handle(selected):
            raise ValueError("no authority adopted")
        value = copy.deepcopy(self.state)
        value["operations"][idem] = {"kind": kind, "handle": selected}
        if "access_volatile_operations" in self.vulns:
            self.state = value
        else:
            self._save(value)
        return selected

    def _initial_may_hold_work(self):
        """False only when the gateway says the initial handle has no effect operation."""
        if self._initial_mutates is None:
            try:
                ops = set(self.client.describe(handle=self.state["initial_handle"])["ops"])
                self._initial_mutates = bool(ops & {"write", "send", "http"})
            except Exception:
                return True  # unknown: keep looking, never assume it is empty
        return self._initial_mutates

    def remember_approval(self, approval, idem):
        self._healthy()
        value = copy.deepcopy(self.state)
        value["operations"][idem]["approval"] = approval
        self._save(value)

    def approval_handle(self, approval):
        self._healthy()
        return next((v["handle"] for v in self.state["operations"].values()
                     if v.get("approval") == approval), None)

    def operation_handle(self, idem):
        self._healthy()
        item = self.state["operations"].get(idem)
        return item["handle"] if item else None

    def outcome(self, idem):
        self._healthy()
        bound = self.operation_handle(idem)
        for handle in ([bound] if bound else self.state["history"]):
            out = self.client.outcome_of(idem, handle=handle)
            if out is not None:
                return out
        return None
