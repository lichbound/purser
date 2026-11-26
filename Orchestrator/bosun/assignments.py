"""Worker-owned assignment policy, replay records and independent audit."""

from __future__ import annotations

import json
import os
import sqlite3

from .client import PurserError, ReplyLost, canonical
from .recovery import RecoveryRequired
from . import migrations
from .workflow import check_model_operation, operation_entry as _entry

# The fields an analyst's typed model call may carry: the gateway sets the token cap itself
# (generationConfig), and the assignment fixes the model.
MODEL_FIELDS = {"model", "contents", "systemInstruction", "tools"}


def valid_model(model):
    """A model assignment: a raw endpoint (interim roots) or one typed operation (signed roots)."""
    if not isinstance(model, dict) or type(model.get("calls")) is not int or not 1 <= model["calls"] <= 8:
        return False
    if set(model) == {"endpoint", "calls"}:
        return isinstance(model["endpoint"], str) and model["endpoint"].startswith("POST ")
    if set(model) == {"operation", "calls"}:
        try:
            check_model_operation(model["operation"])
        except ValueError:
            return False
        return True
    return False


def operation_entry(model):
    return _entry(model["operation"])

VULNERABILITIES = frozenset({"foreign_handle", "role_ops", "generation", "grant_width",
                             "analyst_send", "audit", "operation_bounds", "command_replay", "assignment_persistence"}) | migrations.VULNERABILITIES
ROLES = {"analyst_a", "analyst_b", "assembler", "sender"}


class WorkerState:
    def __init__(self, directory, client, *, vulnerabilities=()):
        if set(vulnerabilities) - VULNERABILITIES:
            raise ValueError("unknown worker vulnerable control")
        self.client, self.vulnerabilities = client, set(vulnerabilities)
        self.memory_assignment = None
        path = directory / "work.sqlite"
        self.db, self.migration = migrations.open_database(path, "worker",
            vulnerabilities=self.vulnerabilities & migrations.VULNERABILITIES)
        self.db.row_factory = sqlite3.Row

    def close(self):
        self.db.close()

    @property
    def assignment(self):
        if "assignment_persistence" in self.vulnerabilities:
            return self.memory_assignment
        row = self.db.execute("SELECT assignment FROM current WHERE id=1").fetchone()
        return json.loads(row[0]) if row else None

    def note(self, command, op, args, generation, outcome, decision=None):
        if "audit" not in self.vulnerabilities:
            self.db.execute("INSERT INTO audit(command,op,idem,generation,outcome,decision) VALUES(?,?,?,?,?,?)",
                (command, op, args.get("idem"), generation, outcome, decision))

    def assign(self, command, assignment):
        a = json.loads(canonical(assignment))
        required = {"run", "role", "generation", "handles", "inputs", "output", "base", "idem", "recipients", "recipient", "subject"}
        model = a.get("model")
        if model is not None and (a["role"] not in ("analyst_a", "analyst_b") or not valid_model(model)):
            raise RecoveryRequired("invalid model assignment")
        if (set(a) - {"model"} != required or a["role"] not in ROLES or not isinstance(a["run"], str)
                or type(a["generation"]) is not int or a["generation"] < 1
                or type(a["base"]) is not int or a["base"] < 1
                or not isinstance(a["idem"], str) or not a["idem"]
                or not isinstance(a["handles"], dict) or not isinstance(a["recipients"], list)
                or any(not isinstance(v, str) for v in a["handles"].values())
                or not isinstance(a["inputs"], list) or not a["inputs"]
                or any(not isinstance(i, list) or len(i) != 2 or not isinstance(i[0], str)
                       or type(i[1]) is not int or i[1] < 1 for i in a["inputs"])):
            raise RecoveryRequired("invalid worker assignment")
        expected = {"read", "send" if a["role"] == "sender" else "write"} | ({"model"} if model else set())
        if set(a["handles"]) != expected or len(set(a["handles"].values())) != len(expected):
            raise RecoveryRequired("invalid assignment handles")
        if a["role"] != "sender" and a["output"] in dict(a["inputs"]):
            raise RecoveryRequired("output overlaps input")
        old = self.assignment
        row = self.db.execute("SELECT * FROM commands WHERE id=?", (command,)).fetchone()
        fingerprint = canonical(a)
        if row and row["fingerprint"] == fingerprint and old == a:
            return json.loads(row["reply"])  # The exact durable receipt, not a new assignment.
        if row:
            raise RecoveryRequired("assignment command conflict")
        if old and "generation" not in self.vulnerabilities and (
                (a["run"], a["role"]) != (old["run"], old["role"])
                or a["generation"] <= old["generation"]):
            raise RecoveryRequired("stale assignment generation")
        for kind, handle in a["handles"].items():
            self.check_grant(a, kind, self.client.describe(handle))
        result = {"assigned": a["generation"]}
        self.db.execute("BEGIN IMMEDIATE")
        try:
            if "assignment_persistence" not in self.vulnerabilities:
                self.db.execute("INSERT OR REPLACE INTO current VALUES(1,?)", (fingerprint,))
            self.db.execute("INSERT INTO commands VALUES(?,?,?,?,?,'done',?)",
                (command, fingerprint, "assign", a["idem"], a["generation"], canonical(result)))
            self.note(command, "assign", a, a["generation"], "assigned")
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        self.memory_assignment = a
        return result

    def check_grant(self, a, kind, grant):
        ops = set(grant["ops"])
        if kind == "model":
            # Exactly one model endpoint or typed operation, its call budget, and nothing else.
            if grant.get("status") != "active":
                raise RecoveryRequired("assignment grant is not active")
            typed = "operation" in a["model"]
            if typed:
                reach = (not grant.get("endpoints")
                         and canonical(grant.get("operations")) == canonical([operation_entry(a["model"])]))
            else:
                reach = grant.get("endpoints") == [a["model"]["endpoint"]] and not grant.get("operations")
            if "grant_width" not in self.vulnerabilities and (
                    ops != {"http"} or grant["objects"] or grant.get("recipients") or not reach
                    or grant.get("pins") or grant.get("writes")
                    or any(grant.get("spend_left") or {})
                    or grant.get("sends_left") is None or grant["sends_left"] > a["model"]["calls"]):
                raise RecoveryRequired("model grant is wider than assignment")
            return
        needs = {"read": {"read"}, "write": {"write"}, "send": {"read", "send"}}[kind]
        if a["role"] != "sender" and "analyst_send" not in self.vulnerabilities and "send" in ops:
            raise RecoveryRequired("analyst cannot hold send authority")
        allowed = needs | ({"send"} if "analyst_send" in self.vulnerabilities else set())
        if "role_ops" not in self.vulnerabilities and (not needs <= ops or not ops <= allowed):
            raise RecoveryRequired("grant operations exceed role")
        if grant.get("status") != "active":
            raise RecoveryRequired("assignment grant is not active")
        if "grant_width" in self.vulnerabilities:
            return
        objects = set(dict(a["inputs"])) if kind == "read" else {a["output"]}
        pins = grant.get("pins", {})
        required_pins = dict(a["inputs"]) if kind in {"read", "send"} else {}
        if (set(grant["objects"]) != objects or grant.get("endpoints") or grant.get("operations")
                or not set(grant.get("recipients", [])) <= set(a["recipients"])
                or (pins and pins != required_pins)
                or (self.client.features.object_views and kind in {"read", "send"} and pins != required_pins)
                or (kind == "write" and set(grant.get("writes", grant["objects"])) != {a["output"]})
                or (kind != "write" and grant.get("writes"))
                or (kind == "send" and (grant.get("max_recipients") != 1
                                         or grant.get("sends_left") not in {0, 1}))):
            raise RecoveryRequired("grant is wider than assignment")

    def authorize(self, op, handle, args, context):
        a = self.assignment
        if not a:
            raise RecoveryRequired("worker has no assignment")
        expected = {n: a[n] for n in ("run", "role", "generation")}
        if "generation" not in self.vulnerabilities and context != expected:
            raise RecoveryRequired("stale operation generation")
        if "foreign_handle" not in self.vulnerabilities and handle not in a["handles"].values():
            raise RecoveryRequired("foreign assignment handle")
        sender = a["role"] == "sender"
        if op == "mail.send" and not sender and "analyst_send" not in self.vulnerabilities:
            raise RecoveryRequired("analyst cannot send mail")
        allowed = {"obj.read", "obj.write"} if not sender else {
            "obj.read", "mail.send", "approval.request", "approval.status", "status.get"}
        if "analyst_send" in self.vulnerabilities:
            allowed.add("mail.send")
        if a.get("model") and not sender:
            allowed.add("op.call" if "operation" in a["model"] else "http.send")
        if "role_ops" not in self.vulnerabilities and op not in allowed:
            raise RecoveryRequired("unsupported worker operation")
        kind = ("read" if op == "obj.read" else "model" if op in {"http.send", "op.call"}
                else "send" if sender else "write")
        if "foreign_handle" not in self.vulnerabilities and handle != a["handles"][kind]:
            raise RecoveryRequired("operation uses wrong assignment handle")
        if "operation_bounds" not in self.vulnerabilities:
            if op == "obj.read" and (args.get("object"), args.get("version")) not in [tuple(i) for i in a["inputs"]]:
                raise RecoveryRequired("read outside assigned versions")
            if op == "obj.write" and (args.get("object") != a["output"]
                    or args.get("expect_version") != a["base"]
                    or args.get("idem") != (a["idem"] if self.client.features.write_idem else None)
                    or set(args) - {"object", "expect_version", "data", "idem"}):
                raise RecoveryRequired("write outside assigned publication")
            if op == "http.send":
                m = a["model"]
                ids = {f"{a['idem']}:model:{k}" for k in range(1, m["calls"] + 1)}
                if (args.get("method") != "POST" or args.get("url") != m["endpoint"].split(" ", 1)[1]
                        or args.get("headers") != {"content-type": "application/json"}
                        or args.get("idem") not in ids
                        or set(args) - {"method", "url", "headers", "body", "idem"}):
                    raise RecoveryRequired("model call outside assignment")
            if op == "op.call":
                m = a["model"]
                ids = {f"{a['idem']}:model:{k}" for k in range(1, m["calls"] + 1)}
                fields = args.get("fields")
                if (set(args) != {"op", "fields", "idem"} or args.get("op") != m["operation"]["op"]
                        or args.get("idem") not in ids or not isinstance(fields, dict)
                        or set(fields) - MODEL_FIELDS or fields.get("model") != m["operation"]["model"]
                        or not isinstance(fields.get("contents"), list)):
                    raise RecoveryRequired("model call outside assignment")
            if op in {"mail.send", "approval.request"}:
                effect = args.get("args") if op == "approval.request" else args
                if op == "approval.request" and args.get("op") != "mail.send":
                    raise RecoveryRequired("only assigned mail can be approved")
                if (effect.get("to") != [a["recipient"]] or effect.get("cc") or effect.get("bcc")
                        or any([p.get("object"), p.get("version")] not in a["inputs"] for p in effect.get("attachments", []))):
                    raise RecoveryRequired("mail outside assigned recipient or inputs")
                expected_id = a["idem"] if op == "mail.send" else f"{a['run']}:{a['role']}:{a['generation']}:approval"
                if args.get("idem") != (expected_id if op == "mail.send" or self.client.features.approval_status else None):
                    raise RecoveryRequired("mail/request operation ID differs from assignment")
        return a

    def answered(self, command):
        """Whether this command already has a recorded reply (a replay returns it at once)."""
        row = self.db.execute("SELECT state FROM commands WHERE id=?", (command,)).fetchone()
        return bool(row and row["state"] == "done")

    def invoke(self, command, op, handle, args, context):
        try:
            a = self.authorize(op, handle, args, context)
        except RecoveryRequired:
            self.note(command, op, args, (context or {}).get("generation"), "denied")
            raise
        fingerprint = canonical([op, handle, args, context])
        row = self.db.execute("SELECT * FROM commands WHERE id=?", (command,)).fetchone()
        if "command_replay" not in self.vulnerabilities and row and row["fingerprint"] != fingerprint:
            raise RecoveryRequired("worker command replay mismatch")
        query = op in {"obj.read", "approval.status", "status.get", "handle.describe"}
        if row and row["state"] == "done" and not query:
            cached = json.loads(row["reply"])
            if cached.get("status") != "uncertain":
                return cached
        safe = query or (op == "obj.write" and self.client.features.write_idem) or (
            op == "approval.request" and self.client.features.approval_status) or op == "mail.send"
        if row and row["state"] == "sending" and not safe:
            raise RecoveryRequired("worker mutation outcome requires reconciliation")
        self.db.execute("INSERT OR REPLACE INTO commands VALUES(?,?,?,?,?,'sending',NULL)",
            (command, fingerprint, op, args.get("idem"), a["generation"]))
        self.note(command, op, args, a["generation"], "sending")
        try:
            result = self.client.call(op, handle, args)
        except (PurserError, ReplyLost):
            self.note(command, op, args, a["generation"], "refused_or_uncertain")
            raise
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.db.execute("UPDATE commands SET state='done',reply=? WHERE id=?", (canonical(result), command))
            self.note(command, op, args, a["generation"], "done", result.get("decision"))
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        return result
