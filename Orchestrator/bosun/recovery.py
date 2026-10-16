"""Replay only operations for which the gateway supplies a safe retry rule."""

from __future__ import annotations

import json
import hashlib

from .client import PurserError, ReplyLost


class RecoveryRequired(RuntimeError):
    pass


class Commands:
    def __init__(self, ledger, clients, checkpoint=None):
        self.ledger, self.clients = ledger, clients
        self.checkpoint = checkpoint or (lambda point, command: None)

    def execute(self, cid, run, peer, method, handle, args, refresh=False):
        request = {"handle": handle, "args": args}
        row, created = self.ledger.command(cid, run, peer, method, request)
        if created:
            self.checkpoint("outbox", row)
        client = self.clients[peer]
        replayable = method in {"read", "describe", "status", "revoke", "invite_cancel", "mail"}
        if method == "write":
            replayable = client.features.write_idem and bool(args.get("idem"))
        if row["state"] == "done" and not refresh:
            return json.loads(row["reply"])
        if row["state"] == "error":
            error = json.loads(row["error"])
            if not (refresh and method == "mail" and error["reason"] == "not_approved"):
                raise PurserError(**error)
        unknown = row["state"] in {"sending", "uncertain", "needs_reconciliation"}
        if row["reply"] and json.loads(row["reply"]).get("status") == "uncertain":
            unknown = True
        if unknown and not replayable:
            self.ledger.outcome(cid, "needs_reconciliation", error="no safe replay contract")
            raise RecoveryRequired(f"{method}: reply lost; gateway reconciliation required")
        self.ledger.outcome(cid, "sending")
        self.checkpoint("sending", row)
        try:
            result = getattr(client, method)(handle, **args)
        except ReplyLost as exc:
            self.ledger.outcome(cid, "uncertain", error="reply lost")
            raise RecoveryRequired(f"{method}: outcome unknown") from exc
        except PurserError as exc:
            if unknown and method in {"mail", "write"}:
                self.ledger.outcome(cid, "needs_reconciliation", error=str(exc))
                raise RecoveryRequired("retry refused; original outcome still unknown") from exc
            self.ledger.outcome(cid, "error", error=json.dumps(
                {"code": exc.code, "reason": exc.reason, "decision": exc.decision}))
            raise
        self.checkpoint("reply", row)
        self.ledger.outcome(cid, "done", result)
        return result

    def replay_pending(self, run):
        """Use the same request and ID. Stop on any unresolved mutation."""
        rows = self.ledger.all("SELECT * FROM outbox WHERE run=? AND state IN "
                               "('pending','sending','uncertain','needs_reconciliation') ORDER BY rowid", (run,))
        for row in rows:
            request = json.loads(row["request"])
            self.execute(row["id"], run, row["peer"], row["method"],
                         request["handle"], request["args"])

    def reconcile_mail(self, cid, decision):
        row = self.ledger.one("SELECT * FROM outbox WHERE id=?", (cid,))
        if not row or row["method"] != "mail":
            raise ValueError("unknown mail command")
        request = json.loads(row["request"])
        args = request["args"]
        status = self.execute(cid + ":status:" + decision, row["run"], row["peer"],
                              "status", request["handle"], {"decision": decision}, refresh=True)
        expected = {"to": [x.lower() for x in args["to"]],
                    "cc": [x.lower() for x in args.get("cc", [])],
                    "bcc": [x.lower() for x in args.get("bcc", [])], "subject": args["subject"],
                    "body_sha256": hashlib.sha256(args["body"].encode()).hexdigest(),
                    "attachments": [[a["object"], a["version"]] for a in args.get("attachments", [])]}
        entries = status["entries"]
        intent = next((e for e in entries if e.get("id") == decision and e.get("kind") == "mail"), None)
        if not intent or (intent.get("peer"), intent.get("idem"), intent.get("mail")) != (row["peer"], args["idem"], expected):
            raise RecoveryRequired("decision does not identify this exact mail operation")
        outcomes = [e["status"] for e in entries if e.get("kind") == "outcome" and e.get("decision") == decision]
        result = outcomes[-1] if outcomes else "uncertain"
        if result not in {"accepted", "failed", "cancelled", "uncertain"}:
            raise RecoveryRequired("unknown effect outcome")
        self.ledger.outcome(cid, "done", {"status": result})
        return result
