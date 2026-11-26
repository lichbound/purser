"""The fixed finite report graph. Authority always comes from Purser."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass

from .client import PurserError, ReplyLost, Unsupported, WireClient, canonical, decode, encode
from .recovery import Commands, RecoveryRequired
from .timing import MAX_MODEL_CALLS, RUN_CAP

STEPS = ("analyst_a", "analyst_b", "assembler", "sender")
DEPENDENCIES = {"analyst_a": (), "analyst_b": (),
                "assembler": ("analyst_a", "analyst_b"), "sender": ("assembler",)}
MAX_BYTES = 65_536
MAX_ATTEMPTS = 3
GRANT_SECONDS = RUN_CAP
GRANT_MARGIN = 5
ANALYSTS = ("analyst_a", "analyst_b")
VULNERABILITIES = frozenset({"result_check", "generation", "durable_outbox", "worker_keys", "attribution", "approval_poll", "effect_receipt",
    "assignment_lifetime", "model_allowance", "recovery_uncertain", "automatic_limit",
    "attempt_limit", "effect_identity", "consumed_result", "known_effects_only", "uncertain_mail_retry"})


def digest(data):
    return hashlib.sha256(data).hexdigest()


def grant_seconds(remaining):
    if remaining <= GRANT_MARGIN:
        raise RecoveryRequired("source authority is too close to expiry")
    return min(GRANT_SECONDS, remaining - GRANT_MARGIN)


@dataclass(frozen=True)
class Report:
    parent: str
    input_a: str = "input-a"
    input_b: str = "input-b"
    input_a_version: int = 1
    input_b_version: int = 1
    draft_a: str = "draft-a"
    draft_b: str = "draft-b"
    report: str = "report"
    grant_recipient: str = "accountant@example.test"
    recipient: str = "accountant@example.test"
    subject: str = "Bosun report"
    # A model the analysts may call through Purser: "POST <url>", and calls per analyst.
    model_endpoint: str = ""
    model_calls: int = 1
    # Or a typed model call (slice 11, D32-C2): {"op": "gemini.generate", "origin", "model",
    # "max_output_tokens"}. The gateway builds each request; signed roots grant only this.
    model_operation: dict | None = None
    # More documents an analyst may choose to read (version 1, pinned), beside its main input.
    extra_a: tuple = ()
    extra_b: tuple = ()
    # Optional operator metadata for display only; Purser does not advertise it.
    mail_lookup: bool | None = None

    def objects(self):
        return [self.input_a, self.input_b, *self.extra_a, *self.extra_b,
                self.draft_a, self.draft_b, self.report]

    def validate(self):
        objects = self.objects()
        if any(not isinstance(o, str) or not o or len(o) > 200 for o in objects) or len(set(objects)) != len(objects):
            raise ValueError("distinct bounded object IDs are required")
        if len(self.extra_a) > 4 or len(self.extra_b) > 4:
            raise ValueError("at most four extra documents per analyst")
        if any(type(v) is not int or v < 1 for v in (self.input_a_version, self.input_b_version)):
            raise ValueError("input versions must be positive integers")
        if len(self.subject) > 200 or any(c in self.subject for c in "\r\n"):
            raise ValueError("invalid subject")
        for recipient in (self.recipient, self.grant_recipient):
            if not re.fullmatch(r"[A-Za-z0-9_.+-]+@[A-Za-z0-9.-]+", recipient):
                raise ValueError("use one unambiguous bare recipient address")
        if not self.parent:
            raise ValueError("a preauthorized coordinator grant is required")
        if self.mail_lookup is not None and type(self.mail_lookup) is not bool:
            raise ValueError("mail_lookup is optional boolean operator metadata")
        if self.model_endpoint and (not self.model_endpoint.startswith("POST ")
                                    or not 1 <= self.model_calls <= MAX_MODEL_CALLS):
            raise ValueError("a model endpoint is 'POST <url>', with 1-8 calls")
        if self.model_operation is not None:
            if self.model_endpoint:
                raise ValueError("a model is either a raw endpoint or a typed operation, not both")
            check_model_operation(self.model_operation)
            if type(self.model_calls) is not int or not 1 <= self.model_calls <= MAX_MODEL_CALLS:
                raise ValueError("a typed model takes 1-8 calls")

    def model_turns(self):
        """Model calls per analyst, or 0 when the analysts don't think with a model."""
        return self.model_calls if (self.model_endpoint or self.model_operation) else 0

    def model_bounds(self):
        """What a model grant names: the raw endpoint, or exactly one typed operation."""
        if self.model_operation:
            return {"operations": [operation_entry(self.model_operation)]}
        return {"endpoints": [self.model_endpoint]}


MODEL_OPERATIONS = {"gemini.generate"}
MAX_OUTPUT_TOKENS = 65_536


def check_model_operation(m):
    if (not isinstance(m, dict) or set(m) != {"op", "origin", "model", "max_output_tokens"}
            or m["op"] not in MODEL_OPERATIONS
            or not isinstance(m["origin"], str)
            or not re.fullmatch(r"https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?", m["origin"])
            or not isinstance(m["model"], str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,100}", m["model"])
            or type(m["max_output_tokens"]) is not int or not 1 <= m["max_output_tokens"] <= MAX_OUTPUT_TOKENS):
        raise ValueError("a typed model is {op: gemini.generate, origin, model, max_output_tokens 1-65536}")
    return m


def operation_entry(m):
    """The grant entry for a typed model: one operation, one origin, one model, one ceiling."""
    return {"op": m["op"], "origin": m["origin"],
            "limits": {"models": [m["model"]], "max_output_tokens": m["max_output_tokens"]}}


class Job:
    """The deterministic worker's narrow I/O surface."""

    def __init__(self, role, inputs, output, base, read, write):
        self.role, self.inputs, self.output, self.base = role, inputs, output, base
        self.read, self.write = read, write


def deterministic_worker(job):
    pieces = [job.read(o, v) for o, v in job.inputs]
    if job.role.startswith("analyst"):
        data = pieces[0].upper()
    else:
        data = b"# Analyst A\n" + pieces[0] + b"\n# Analyst B\n" + pieces[1]
    return job.write(data)


class Workflow:
    def __init__(self, ledger, coordinator, workers, *, worker=deterministic_worker,
                 checkpoint=None, vulnerabilities=()):
        if set(vulnerabilities) - VULNERABILITIES:
            raise ValueError("unknown Bosun vulnerable control")
        self.ledger, self.coordinator, self.workers = ledger, coordinator, workers
        self.worker, self.vulnerabilities = worker, set(vulnerabilities)
        if "worker_keys" not in self.vulnerabilities and any(isinstance(c, WireClient) for c in workers.values()):
            raise ValueError("worker WireClients retain private keys; use subprocess proxies")
        coordinator.negotiate()
        self.timing = coordinator.timing
        for client in workers.values():
            client.negotiate()
        clients = {coordinator.peer: coordinator, **{c.peer: c for c in workers.values()}}
        if len(clients) != 5 or set(workers) != set(STEPS):
            raise ValueError("coordinator and four separately bound worker clients are required")
        self.commands = Commands(ledger, clients, checkpoint, observer=coordinator,
                                 vulnerabilities=self.vulnerabilities & {"uncertain_mail_retry"})
        for client in workers.values():
            if getattr(client, "process_worker", False):
                saved = ledger.one("SELECT request FROM outbox WHERE peer=? AND method='assign' ORDER BY rowid DESC LIMIT 1", (client.peer,))
                if saved:
                    client.bind(json.loads(saved["request"])["args"])

    def create(self, run, report):
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,48}", run):
            raise ValueError("invalid run ID")
        report.validate()
        self.timing.run_seconds(report.model_turns())
        with self.ledger.transaction() as db:
            old = self.ledger.one("SELECT config FROM runs WHERE id=?", (run,))
            if old:
                if canonical(asdict(Report(**json.loads(old["config"])))) != canonical(asdict(report)):
                    raise ValueError("run ID already has another configuration")
                return
            if db.execute("SELECT count(*) FROM runs").fetchone()[0]:
                raise ValueError("this first-slice ledger holds one finite run")
            db.execute("INSERT INTO runs VALUES (?,?,'ready',NULL)", (run, canonical(asdict(report))))
            for role in STEPS:
                state = "blocked" if DEPENDENCIES[role] else "ready"
                db.execute("INSERT INTO steps(run,name,state) VALUES (?,?,?)", (run, role, state))
                db.execute("INSERT INTO attempts(run,step,generation,state) VALUES (?,?,1,'ready')", (run, role))

    def _call(self, run, role, generation, tag, client, method, handle, args, refresh=False):
        cid = f"{run}:{role}:{generation}:{tag}"
        if method == "derive":
            saved = self.ledger.one("SELECT request FROM outbox WHERE id=?", (cid,))
            if saved:
                request = json.loads(saved["request"])
                # Freeze issuance bounds before transmission, including its
                # relative lifetime. Recovery must replay that exact request.
                stable = lambda value: {k: v for k, v in value.items() if k not in {"expires_in", "idem"}}
                if request["handle"] != handle or stable(request["args"]) != stable(args):
                    raise ValueError("issuance command changed")
                args = request["args"]
        if "durable_outbox" in self.vulnerabilities:
            return getattr(client, method)(handle, **args)
        return self.commands.execute(cid, run, client.peer, method, handle, args, refresh)

    def _config(self, run):
        row = self.ledger.one("SELECT * FROM runs WHERE id=?", (run,))
        if row is None:
            raise ValueError("unknown run")
        return row, Report(**json.loads(row["config"]))

    def _bootstrap(self, run, config):
        row, _ = self._config(run)
        if row["handle"]:
            return row["handle"]
        described = self._call(run, "run", 0, "describe", self.coordinator,
                               "describe", config.parent, {})
        remaining = min(self.timing.run_seconds(config.model_turns()),
                        grant_seconds(described["expires_in"]))
        bounds = {"for": self.coordinator.peer, "ops": ["derive", "read", "write", "send"],
                  "objects": config.objects(),
                  "recipients": [config.grant_recipient], "expires_in": remaining,
                  "max_sends": 1, "max_recipients": 1}
        granted = self._call(run, "run", 0, "derive", self.coordinator, "derive", config.parent, bounds)
        with self.ledger.transaction() as db:
            db.execute("UPDATE runs SET handle=?,state='running' WHERE id=?", (granted["handle"], run))
        return granted["handle"]

    def _artifact(self, run, role):
        return self.ledger.one("SELECT a.* FROM artifacts a JOIN steps s ON a.run=s.run "
                               "AND a.step=s.name AND a.generation=s.generation WHERE a.run=? AND a.step=?",
                               (run, role))

    def _inputs_output(self, run, role, config):
        if role == "analyst_a":
            return [(config.input_a, config.input_a_version)] + [(x, 1) for x in config.extra_a], config.draft_a
        if role == "analyst_b":
            return [(config.input_b, config.input_b_version)] + [(x, 1) for x in config.extra_b], config.draft_b
        deps = [self._artifact(run, name) for name in DEPENDENCIES[role]]
        if any(row is None for row in deps):
            raise RecoveryRequired("dependency has no verified artifact")
        return [(row["object"], row["version"]) for row in deps], config.report

    def _handles(self, run, role, generation, inputs, output, root):
        client = self.workers[role]
        row = self.ledger.one("SELECT * FROM attempts WHERE run=? AND step=? AND generation=?", (run, role, generation))
        handles = json.loads(row["handles"])
        described = self._call(run, role, generation, "parent-limits", self.coordinator, "describe", root, {}, refresh=True)
        common = {"for": client.peer, "expires_in": grant_seconds(described["expires_in"])}
        roles = {"read": {**common, "ops": ["read"], "objects": [o for o, v in inputs]}}
        if self.coordinator.features.object_views:
            roles["read"]["pins"] = dict(inputs)
        if role != "sender":
            roles["write"] = {**common, "ops": ["write"], "objects": [output]}
            if self.coordinator.features.object_views:
                roles["write"]["writes"] = [output]
        else:
            roles["send"] = {**common, "ops": ["read", "send"], "objects": [output],
                             "recipients": [self._config(run)[1].grant_recipient],
                             "max_sends": 1, "max_recipients": 1}
            if self.coordinator.features.object_views:
                roles["send"]["pins"] = dict(inputs)
        config = self._config(run)[1]
        if role in ANALYSTS and config.model_turns() and getattr(client, "process_worker", False):
            # Its own budget, beside the run's: a model call must never spend the report's one send.
            # Derived from the parent, so stop() revokes it separately (below).
            roles["model"] = {**common, "ops": ["http"], "objects": [],
                              **config.model_bounds(), "max_sends": config.model_calls}
        for kind, bounds in roles.items():
            if kind not in handles:
                source = root
                if kind == "model":
                    source = config.parent
                    if "model_allowance" not in self.vulnerabilities:
                        # One durable pool for the logical step, shared by every generation.
                        limits = self.coordinator.describe(config.parent)
                        pool = self._call(run, role, 0, "model-allowance", self.coordinator, "derive", config.parent,
                            {"for": self.coordinator.peer, "ops": ["derive", "http"], "objects": [],
                             **config.model_bounds(), "max_sends": config.model_calls,
                             "expires_in": grant_seconds(limits["expires_in"])})
                        source = pool["handle"]
                got = self._call(run, role, generation, "grant-" + kind, self.coordinator, "derive", source, bounds)
                handles[kind] = got["handle"]
                with self.ledger.transaction() as db:
                    db.execute("UPDATE attempts SET handles=?,state='assigned' WHERE run=? AND step=? AND generation=?",
                               (canonical(handles), run, role, generation))
                    db.execute("UPDATE steps SET state='assigned' WHERE run=? AND name=?", (run, role))
        dispatched = self.ledger.one("SELECT id FROM outbox WHERE run=? AND id IN (?,?) AND state!='pending'",
            (run, f"{run}:{role}:{generation}:compute", f"{run}:{role}:{generation}:mail"))
        if self.coordinator.features.lineage_view and not dispatched and not self.ledger.one(
                "SELECT seq FROM events WHERE run=? AND kind='scope' AND subject=?",
                (run, f"{role}:{generation}")):
            from .inspect import tree_view
            tree = tree_view(self.coordinator, config.parent)
            self.ledger.record(run, "scope", f"{role}:{generation}", detail={
                "source": "Purser handle.tree before assignment",
                "generation": generation,
                "grants": [g for g in tree["grants"] if g["holder"] == client.peer]})
        return handles

    def _fits(self, run, role, generation, handles, config):
        if "assignment_lifetime" in self.vulnerabilities:
            return
        if role == "sender":
            sent = self.ledger.one("SELECT state FROM outbox WHERE id=?", (f"{run}:sender:{generation}:mail",))
            if sent and sent["state"] in {"sending", "uncertain", "needs_reconciliation", "done"}:
                return  # Outcome lookup must still work after authority ends.
        needed = self.timing.step_seconds(role, config.model_turns())
        for kind, handle in handles.items():
            limits = self._call(run, role, generation, "current-" + kind, self.workers[role],
                                "describe", handle, {}, refresh=True)
            if limits["status"] != "active" or limits["expires_in"] < needed:
                raise RecoveryRequired(f"{role} may need {needed:g} s; its {kind} grant has "
                                       f"{limits['expires_in']:.0f} s left ({limits['status']})")
            if kind == "model" and limits.get("sends_left") == 0:
                pause = self.ledger.one("SELECT reason FROM pauses WHERE run=? AND step=? ORDER BY generation DESC LIMIT 1", (run, role))
                raise RecoveryRequired(pause["reason"] if pause else f"{role}: shared model allowance exhausted")

    def advance(self, run):
        # One automatic replacement per step, durable across controller restarts.
        while True:
            result = self._advance(run)
            if result["state"] != "paused" or not getattr(self, "recoverable", None):
                return result
            role, generation = self.recoverable
            try:
                if self._recover_publication(run, role, generation):
                    continue
            except RecoveryRequired as exc:
                self.last_pause += f"; recovery blocked: {exc}"
                return result
            used = self.ledger.one("SELECT count(*) AS n FROM pauses WHERE run=? AND step=? AND automatic=1", (run, role))["n"]
            if used and "automatic_limit" not in self.vulnerabilities:
                return result
            try:
                replaced = self.replace(run, role, automatic=True)
            except (ValueError, RecoveryRequired, Unsupported) as exc:
                self.last_pause += f"; replacement blocked: {exc}"
                return self.ledger.summary(run)
            if replaced:
                print(f"Replaced {role} generation {generation}: {self.last_pause}", flush=True)

    def _advance(self, run):
        self.recoverable = None
        role, generation = "run", 0
        row, config = self._config(run)
        if row["state"] in {"stopped", "complete", "failed"}:
            return self.ledger.summary(run)
        if row["state"] == "stopping":
            return self.stop(run)
        try:
            try:
                self.timing.run_seconds(config.model_turns())
            except ValueError as exc:
                raise RecoveryRequired(str(exc)) from exc
            self.commands.replay_pending(run)
            root = self._bootstrap(run, config)
            for role in STEPS:
                step = self.ledger.one("SELECT * FROM steps WHERE run=? AND name=?", (run, role))
                if step["state"] == "result_available" and role != "sender":
                    continue
                if step["effect"] == "accepted":
                    continue
                if step["state"] in {"failed", "cancelled"}:
                    raise RecoveryRequired("a step requires explicit intervention")
                inputs, output = self._inputs_output(run, role, config)
                generation = step["generation"]
                handles = self._handles(run, role, generation, inputs, output, root)
                self._fits(run, role, generation, handles, config)
                with self.ledger.transaction() as db:
                    db.execute("UPDATE steps SET state='running' WHERE run=? AND name=?", (run, role))
                    db.execute("UPDATE attempts SET state='running' WHERE run=? AND step=? AND generation=?",
                               (run, role, generation))
                if role == "sender":
                    self._send(run, generation, inputs, handles, config)
                else:
                    self._compute(run, role, generation, inputs, output, handles, root)
            with self.ledger.transaction() as db:
                db.execute("UPDATE runs SET state='complete' WHERE id=?", (run,))
        except (RecoveryRequired, Unsupported) as exc:
            self.last_pause = str(exc)  # why, for the person watching (the ledger keeps state)
            with self.ledger.transaction() as db:
                db.execute("UPDATE runs SET state='paused' WHERE id=?", (run,))
                db.execute("INSERT INTO pauses(run,step,generation,reason) VALUES(?,?,?,?) "
                           "ON CONFLICT(run,step,generation) DO UPDATE SET reason=excluded.reason",
                           (run, role, generation, str(exc)))
            if role in STEPS[:-1] and getattr(exc, "retryable", False):
                self.recoverable = role, generation
        except PurserError:
            with self.ledger.transaction() as db:
                db.execute("UPDATE runs SET state='failed' WHERE id=?", (run,))
            raise
        return self.ledger.summary(run)

    def _compute(self, run, role, generation, inputs, output, handles, root):
        client = self.workers[role]
        base = self._call(run, role, generation, "output-base", self.coordinator, "read", root, {"object": output})
        if getattr(client, "process_worker", False):
            self._assign_worker(run, role, generation, inputs, output, base["version"], handles)
            args = {"role": role, "inputs": inputs, "output": output, "base": base["version"],
                    "read_handle": handles["read"]}
            if client.features.write_idem:
                args["idem"] = f"{run}:{role}:{generation}:write"
            proposed = self._call(run, role, generation, "compute", client, "compute", handles["write"], args)
            if not self.submit(run, role, generation, proposed, base["version"]):
                raise RecoveryRequired("worker result was not verified")
            return

        def read(object, version):
            result = self._call(run, role, generation, f"read-{object}-{version}", client,
                                "read", handles["read"], {"object": object, "version": version})
            data = decode(result["data"])
            if len(data) > MAX_BYTES:
                raise RecoveryRequired("input exceeds the report limit")
            try:
                data.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise RecoveryRequired("report inputs must be UTF-8 text") from exc
            return data

        def write(data):
            if not isinstance(data, bytes) or len(data) > MAX_BYTES:
                raise RecoveryRequired("output exceeds the report limit")
            args = {"object": output, "expect_version": base["version"], "data": encode(data)}
            if client.features.write_idem:
                args["idem"] = f"{run}:{role}:{generation}:write"
            result = self._call(run, role, generation, "write", client, "write", handles["write"], args)
            return {"object": output, "version": result["version"], "digest": digest(data)}

        proposed = self.worker(Job(role, inputs, output, base["version"], read, write))
        if not self.submit(run, role, generation, proposed, base["version"]):
            raise RecoveryRequired("worker result was not verified")

    def _assign_worker(self, run, role, generation, inputs, output, base, handles):
        client = self.workers[role]
        config = self._config(run)[1]
        assignment = {"run": run, "role": role, "generation": generation, "handles": handles,
            "inputs": inputs, "output": output, "base": base,
            "idem": f"{run}:{role}:{generation}:" + ("mail" if role == "sender" else "write"),
            "recipients": [config.grant_recipient], "recipient": config.recipient, "subject": config.subject}
        if "model" in handles:
            assignment["model"] = ({"operation": dict(config.model_operation), "calls": config.model_calls}
                                   if config.model_operation else
                                   {"endpoint": config.model_endpoint, "calls": config.model_calls})
        client.bind(assignment)
        self._call(run, role, generation, "assign", client, "assign", None, assignment, refresh=True)

    def submit(self, run, role, generation, artifact, base=1, *, recovered_command=None):
        step = self.ledger.one("SELECT * FROM steps WHERE run=? AND name=?", (run, role))
        row, config = self._config(run)
        if row["state"] in {"stopped", "stopping"}:
            return False
        if "generation" not in self.vulnerabilities and step["generation"] != generation:
            return False
        actual = None
        if "result_check" not in self.vulnerabilities:
            if not isinstance(artifact, dict) or set(artifact) != {"object", "version", "digest"}:
                return False
            inputs, output = self._inputs_output(run, role, config)
            if artifact["object"] != output or type(artifact["version"]) is not int or artifact["version"] <= base:
                return False
            actual = self._call(run, role, generation, "verify-result", self.coordinator,
                                "read", row["handle"], {"object": output, "version": artifact["version"]})
            data = decode(actual["data"])
            if len(data) > MAX_BYTES or digest(data) != artifact["digest"]:
                return False
            if (self.coordinator.features.read_attribution and "attribution" not in self.vulnerabilities
                    and (actual.get("written_by") or {}).get("peer") != self.workers[role].peer):
                return False
        with self.ledger.transaction() as db:
            db.execute("INSERT OR REPLACE INTO artifacts VALUES (?,?,?,?,?,?)",
                       (run, role, generation, artifact["object"], artifact["version"], artifact["digest"]))
            if actual is not None:
                db.execute("INSERT OR REPLACE INTO artifact_evidence VALUES (?,?,?,?)",
                           (run, role, generation, canonical(actual.get("written_by"))))
            db.execute("UPDATE steps SET state='result_available' WHERE run=? AND name=?", (run, role))
            db.execute("UPDATE attempts SET state='result_available' WHERE run=? AND step=? AND generation=?",
                       (run, role, generation))
            if recovered_command:
                db.execute("UPDATE outbox SET state='done',reply=?,error=NULL WHERE id=?",
                           (canonical(artifact), recovered_command))
                self.ledger.record(run, "recovery", recovered_command, "publication")
        return True

    def _recover_publication(self, run, role, generation):
        """Recover a settled compute reply without publishing another version."""
        if not self.coordinator.features.status_by_idem:
            return False
        cid = f"{run}:{role}:{generation}:compute"
        command = self.ledger.one("SELECT * FROM outbox WHERE id=?", (cid,))
        if not command or command["state"] not in {"sending", "uncertain", "needs_reconciliation"}:
            return False
        args = json.loads(command["request"])["args"]
        if not args.get("idem"):
            return False
        row, config = self._config(run)
        try:
            entries = self.coordinator.status(config.parent, idem=args["idem"])["entries"]
        except PurserError as exc:
            if exc.reason == "unknown_decision":
                return False
            raise RecoveryRequired("published result lookup unavailable") from exc
        except ReplyLost as exc:
            raise RecoveryRequired("published result lookup unavailable") from exc
        head = next((e for e in entries if e.get("kind") == "write"), None)
        if not head:
            return False
        outcomes = [e for e in entries if e.get("kind") == "outcome" and e.get("decision") == head["id"]]
        if not outcomes or outcomes[-1].get("status") != "published":
            return False
        from .inspect import effect_evidence
        evidence = effect_evidence(self.ledger, self.coordinator, run, role,
                                   vulnerabilities=self.vulnerabilities & {"known_effects_only"})
        if evidence["unresolved"] or evidence["unavailable"]:
            return False
        if head.get("peer") != self.workers[role].peer or head.get("object") != args["output"]:
            raise RecoveryRequired("publication does not identify this worker's output")
        version = outcomes[-1].get("version", head.get("version"))
        try:
            actual = self.coordinator.read(row["handle"], args["output"], version)
        except (PurserError, ReplyLost) as exc:
            raise RecoveryRequired("settled publication requires verification before proceeding") from exc
        proposed = {"object": args["output"], "version": version, "digest": digest(decode(actual["data"]))}
        if not self.submit(run, role, generation, proposed, args["base"], recovered_command=cid):
            raise RecoveryRequired("settled publication failed verification")
        print(f"Recovered {role} generation {generation}: Purser confirmed the existing publication", flush=True)
        return True

    def _send(self, run, generation, inputs, handles, config):
        client = self.workers["sender"]
        object, version = inputs[0]
        if getattr(client, "process_worker", False):
            self._assign_worker(run, "sender", generation, inputs, object, version, handles)
        report = self._call(run, "sender", generation, "read-report", client, "read",
                            handles["read"], {"object": object, "version": version})
        body = decode(report["data"])
        if digest(body) != self._artifact(run, "assembler")["digest"]:
            raise RecoveryRequired("selected report changed")
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise RecoveryRequired("report must be UTF-8 text") from exc
        args = {"to": [config.recipient], "subject": config.subject,
                "body": text, "attachments": [{"object": object, "version": version}]}
        step = self.ledger.one("SELECT * FROM steps WHERE run=? AND name='sender'", (run,))
        if config.recipient != config.grant_recipient:
            if not step["approval"]:
                approval = self._call(run, "sender", generation, "approval", client,
                                      "approval_request", handles["send"], {"op": "mail.send", "args": args})
                with self.ledger.transaction() as db:
                    db.execute("UPDATE steps SET approval=?,effect='waiting_approval' WHERE run=? AND name='sender'",
                               (approval["approval"], run))
                raise RecoveryRequired("person's exact approval required")
            if not self.coordinator.features.requester_budget:
                raise Unsupported("requester-budget protection is required before approved delivery")
            prior_mail = self.ledger.one("SELECT state FROM outbox WHERE id=?",
                                          (f"{run}:sender:{generation}:mail",))
            dispatched = prior_mail and prior_mail["state"] in {"sending", "uncertain", "needs_reconciliation", "done"}
            if self.coordinator.features.approval_status and not dispatched and "approval_poll" not in self.vulnerabilities:
                # An ancestor-scoped observation records a trusted decision time
                # for metrics, without accepting a worker's polling claim.
                own = self.ledger.one("SELECT handle FROM runs WHERE id=?", (run,))["handle"]
                approval = self._call(run, "sender", generation, "approval-observation", self.coordinator,
                    "approval_status", own, {"approval": step["approval"]}, refresh=True)
                if approval["status"] != "approved":
                    raise RecoveryRequired("waiting for an approved, live person decision")
            args["approval"] = step["approval"]
        args["idem"] = f"{run}:sender:{generation}:mail"
        refresh = step["effect"] in {"uncertain", "waiting_approval"}
        with self.ledger.transaction() as db:
            db.execute("UPDATE steps SET state='result_available',effect='uncertain' WHERE run=? AND name='sender'", (run,))
        try:
            result = self._call(run, "sender", generation, "mail", client, "mail", handles["send"], args, refresh)
        except PurserError as exc:
            if exc.reason in {"not_approved", "approval_expired"}:
                with self.ledger.transaction() as db:
                    db.execute("UPDATE steps SET effect='waiting_approval' WHERE run=? AND name='sender'", (run,))
                raise RecoveryRequired("waiting for the person's decision") from exc
            raise
        status = result["status"]
        if ("effect_receipt" not in self.vulnerabilities and
                (self.coordinator.features.status_by_idem or
                 (self.coordinator.features.send_decision and result.get("decision")))):
            try:
                # A worker's claimed receipt is not evidence. Query Purser
                # through the coordinator's own authenticated connection.
                status = self.commands.reconcile_mail(f"{run}:sender:{generation}:mail")
            except (PurserError, RecoveryRequired) as exc:
                raise RecoveryRequired("gateway has not confirmed the worker's exact effect") from exc
        if status not in {"accepted", "failed", "uncertain", "cancelled"}:
            raise RecoveryRequired("unknown send status")
        with self.ledger.transaction() as db:
            db.execute("UPDATE steps SET effect=? WHERE run=? AND name='sender'", (status, run))
            if status == "accepted":
                db.execute("UPDATE attempts SET state='result_available' WHERE run=? AND step='sender' AND generation=?", (run, generation))
        if status != "accepted":
            if status == "uncertain":
                from .mail_evidence import waiting_for_mail
                raise RecoveryRequired(waiting_for_mail(config.mail_lookup) +
                                       "; reservation held; Bosun never resends")
            raise RecoveryRequired("send has not been confirmed accepted")

    def stop(self, run):
        row, _ = self._config(run)
        if row["state"] == "stopped":
            return self._stopped_summary(run)
        with self.ledger.transaction() as db:
            db.execute("UPDATE runs SET state='stopping' WHERE id=?", (run,))
        root = row["handle"]
        if not root:
            command = self.ledger.one("SELECT * FROM outbox WHERE id=?", (f"{run}:run:0:derive",))
            if command and command["state"] == "done":
                root = json.loads(command["reply"])["handle"]
            elif command and self.coordinator.features.command_idem:
                request = json.loads(command["request"])
                recovered = self.commands.execute(command["id"], run, command["peer"], command["method"],
                                                    request["handle"], request["args"])
                root = recovered["handle"]
            elif command and command["state"] != "pending":
                raise RecoveryRequired("unknown run grant; stop cannot claim revocation")
        if root:
            self._call(run, "run", 0, "stop", self.coordinator, "revoke", root, {})
        # Model handles hang off the parent, not the run grant: revoke each one too.
        for attempt in self.ledger.all("SELECT step, generation, handles FROM attempts WHERE run=?", (run,)):
            model = json.loads(attempt["handles"]).get("model")
            if model:
                self._call(run, attempt["step"], attempt["generation"], "stop-model", self.coordinator,
                           "revoke", model, {})
        # Recover issuance replies before claiming that every model pool ended.
        for command in self.ledger.all("SELECT * FROM outbox WHERE run=? AND id LIKE ?", (run, "%:model-allowance")):
            request = json.loads(command["request"])
            pool = self.commands.execute(command["id"], run, command["peer"], command["method"], request["handle"], request["args"])
            self._call(run, command["id"].split(":")[1], 0, "stop-allowance", self.coordinator, "revoke", pool["handle"], {})
        with self.ledger.transaction() as db:
            db.execute("UPDATE runs SET state='stopped' WHERE id=?", (run,))
            db.execute("UPDATE steps SET state='cancelled' WHERE run=? AND state!='result_available'", (run,))
        return self._stopped_summary(run)

    def _stopped_summary(self, run):
        from .inspect import inspect_run
        inspection = inspect_run(self.ledger, self.coordinator, run)
        if not self.ledger.one("SELECT seq FROM events WHERE run=? AND kind='stop_snapshot'", (run,)):
            self.ledger.record(run, "stop_snapshot", run, "stopped", {
                "authority": inspection["authority"], "effects": inspection["effects"]})
        return {**self.ledger.summary(run), "inspection": inspection}

    def reconcile(self, run, decision=None):
        step = self.ledger.one("SELECT * FROM steps WHERE run=? AND name='sender'", (run,))
        if step is None:
            raise ValueError("unknown run")
        cid = f"{run}:sender:{step['generation']}:mail"
        status = self.commands.reconcile_mail(cid, decision)
        with self.ledger.transaction() as db:
            db.execute("UPDATE steps SET effect=? WHERE run=? AND name='sender'", (status, run))
        return status

    def replace(self, run, role, *, automatic=False):
        row, _ = self._config(run)
        if row["state"] in {"stopped", "stopping", "complete"} or (role == "sender" and "effect_identity" not in self.vulnerabilities):
            raise ValueError("run or effect is not replaceable")
        step = self.ledger.one("SELECT * FROM steps WHERE run=? AND name=?", (run, role))
        if not step or (step["generation"] >= MAX_ATTEMPTS and "attempt_limit" not in self.vulnerabilities):
            raise ValueError("attempt limit or unknown step")
        for successor in STEPS:
            if role in DEPENDENCIES[successor]:
                state = self.ledger.one("SELECT state FROM steps WHERE run=? AND name=?", (run, successor))["state"]
                if state not in {"blocked", "ready"} and "consumed_result" not in self.vulnerabilities:
                    raise ValueError("a successor already consumed this result")
        attempt = self.ledger.one("SELECT * FROM attempts WHERE run=? AND step=? AND generation=?",
                                  (run, role, step["generation"]))
        for kind, handle in json.loads(attempt["handles"]).items():
            self._call(run, role, step["generation"], "revoke-" + kind, self.coordinator, "revoke", handle, {})
        # Fence the old attempt before looking up outcomes. A late request cannot
        # pass Purser's final check after revocation. No resend occurs here.
        if "recovery_uncertain" not in self.vulnerabilities:
            from .inspect import effect_evidence
            evidence = effect_evidence(self.ledger, self.coordinator, run, role,
                                       vulnerabilities=self.vulnerabilities & {"known_effects_only"})
            if evidence["unresolved"] or evidence["unavailable"]:
                raise RecoveryRequired("earlier effect is unresolved; its identity and reservation are retained")
        if automatic and self._recover_publication(run, role, step["generation"]):
            return False
        with self.ledger.transaction() as db:
            self.ledger.record(run, "replacement", role, "automatic" if automatic else "manual",
                               {"generation": step["generation"] + 1})
            if automatic:
                db.execute("UPDATE pauses SET automatic=1 WHERE run=? AND step=? AND generation=?", (run, role, step["generation"]))
            db.execute("UPDATE outbox SET state='superseded' WHERE run=? AND id LIKE ? "
                       "AND state IN ('pending','sending','uncertain','needs_reconciliation')",
                       (run, f"{run}:{role}:{step['generation']}:%"))
            db.execute("UPDATE attempts SET state='superseded' WHERE run=? AND step=? AND generation=?",
                       (run, role, step["generation"]))
            db.execute("UPDATE steps SET generation=generation+1,state='ready' WHERE run=? AND name=?", (run, role))
            db.execute("INSERT INTO attempts(run,step,generation,state) VALUES (?,?,?,'ready')",
                       (run, role, step["generation"] + 1))
            db.execute("UPDATE runs SET state='running' WHERE id=?", (run,))
        return True
