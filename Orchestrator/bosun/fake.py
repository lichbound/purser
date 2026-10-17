"""A test service for the used Purser semantics, never a production authority."""

from __future__ import annotations

import hashlib
import secrets

from .client import Features, Operations, PurserError, ReplyLost, canonical, decode, encode
from .timing import LAB_EFFECT_SECONDS

VULNERABILITIES = frozenset({"peer_binding", "narrowing", "scope", "shared_budget",
                             "liveness", "replay", "pins", "writes"})


class FakeClient(Operations):
    def __init__(self, service, peer):
        self.service, self.peer, self.features = service, peer, service.features
        self.configured_effect_seconds = dict(LAB_EFFECT_SECONDS)

    def call(self, op, handle, args):
        return self.service.call(self.peer, op, handle, args)


class FakePurser:
    def __init__(self, features=Features(), vulnerabilities=()):
        if set(vulnerabilities) - VULNERABILITIES:
            raise ValueError("unknown fake vulnerable control")
        self.features, self.vulnerabilities = features, set(vulnerabilities)
        self.grants, self.objects, self.pools, self.replays = {}, {}, {}, {}
        self.decisions, self.approvals, self.invitations = {}, {}, {}
        self.deliveries, self.calls, self.losses = [], [], {}
        self.peers, self.people = set(), set()
        self.now, self.uncertain_next = 0.0, False

    def client(self, peer):
        self.peers.add(peer)
        return FakeClient(self, peer)

    def create(self, object, data):
        self.objects[object] = [{"version": 1, "data": encode(data), "writer": "fixture"}]

    def root(self, peer, *, ops, objects=(), recipients=(), limit=1, person=False):
        self.peers.add(peer)
        if person:
            self.people.add(peer)
        pool = "pool-" + secrets.token_hex(8)
        self.pools[pool] = {"limit": limit, "spent": 0, "reserved": 0}
        token = "h_" + secrets.token_hex(16)
        self.grants[token] = {"peer": peer, "parent": None, "ops": list(ops),
                              "objects": list(objects), "recipients": list(recipients),
                              "expires": self.now + 3600, "revoked": False, "pools": [pool],
                              "writes": None, "pins": {}, "max_recipients": None}
        return token

    def chain(self, handle):
        chain = [handle]
        while self.grants[chain[-1]]["parent"]:
            chain.append(self.grants[chain[-1]]["parent"])
        return chain

    def _grant(self, peer, handle, operation=None, live=True):
        g = self.grants.get(handle)
        if g is None:
            raise PurserError("denied", "unknown_handle")
        if "peer_binding" not in self.vulnerabilities and g["peer"] != peer:
            raise PurserError("denied", "wrong_peer")
        if operation and operation not in g["ops"]:
            raise PurserError("denied", "op_not_granted")
        if live and "liveness" not in self.vulnerabilities:
            for token in self.chain(handle):
                if self.grants[token]["revoked"]:
                    raise PurserError("denied", "revoked")
                if self.grants[token]["expires"] <= self.now:
                    raise PurserError("denied", "expired")
        return g

    def _scope(self, grant, object, write=False, version=None):
        if "scope" not in self.vulnerabilities and (
                object not in self.objects or object not in grant["objects"]):
            raise PurserError("denied", "out_of_scope")
        if write and object in grant["pins"] and "pins" not in self.vulnerabilities:
            raise PurserError("denied", "out_of_scope")
        if (write and grant["writes"] is not None and object not in grant["writes"]
                and "writes" not in self.vulnerabilities):
            raise PurserError("denied", "out_of_scope")
        if (not write and object in grant["pins"] and "pins" not in self.vulnerabilities):
            pin = grant["pins"][object]
            if version is not None and version != pin:
                raise PurserError("denied", "out_of_scope")
            return pin
        return version

    def _derived(self, handle, args):
        parent = self.grants[handle]
        objects, ops = args.get("objects", []), args["ops"]
        writes, pins = args.get("writes"), args.get("pins", {})
        expires = self.now + args["expires_in"]
        if "narrowing" not in self.vulnerabilities and (
            not set(ops) <= set(parent["ops"])
            or not set(objects) <= set(parent["objects"])
            or not set(args.get("recipients", [])) <= set(parent["recipients"])
            or not self.now < expires <= parent["expires"]
            or (args.get("max_sends") is not None and args["max_sends"] < 0)
            or (writes is not None and not set(writes) <= set(objects))
            or (parent["writes"] is not None and
                (writes is None or not set(writes) <= set(parent["writes"])))
            or not set(pins) <= set(objects)
            or any(o in objects and pins.get(o) != v for o, v in parent["pins"].items())
            or (parent["max_recipients"] is not None and
                args.get("max_recipients", parent["max_recipients"]) > parent["max_recipients"])
        ):
            raise PurserError("denied", "not_narrower")
        if any(type(v) is not int or v < 1 for v in pins.values()):
            raise PurserError("malformed", "schema")
        pools = list(parent["pools"])
        if "shared_budget" in self.vulnerabilities:
            copied = []
            for p in pools:
                new = "pool-" + secrets.token_hex(8)
                self.pools[new] = {"limit": self.pools[p]["limit"], "spent": 0, "reserved": 0}
                copied.append(new)
            pools = copied
        if args.get("max_sends") is not None:
            p = "pool-" + secrets.token_hex(8)
            self.pools[p] = {"limit": args["max_sends"], "spent": 0, "reserved": 0}
            pools.append(p)
        token = "h_" + secrets.token_hex(16)
        self.grants[token] = {"peer": args["for"], "parent": handle, "ops": list(ops),
                              "objects": list(objects), "recipients": args.get("recipients", []),
                              "expires": expires, "revoked": False, "pools": pools,
                              "writes": writes, "pins": pins,
                              "max_recipients": args.get("max_recipients", parent["max_recipients"])}
        return {"handle": token}

    def lose_reply(self, op, count=1):
        self.losses[op] = count

    def _replay_key(self, handle, idem):
        return self.chain(handle)[-1] + ":" + idem

    def call(self, peer, op, handle, args):
        self.calls.append({"peer": peer, "op": op, "handle": handle, "args": args.copy()})
        command = op in {"handle.derive", "agent.invite", "approval.request"} and "idem" in args
        key = "command:" + canonical([peer, handle, op, args.get("idem")])
        if command and key in self.replays:
            old = self.replays[key]
            self._grant(peer, handle)
            if old["fingerprint"] != canonical(args):
                raise PurserError("conflict", "replay_mismatch")
            result = old["result"].copy()
        else:
            result = self._execute(peer, op, handle, args)
            if command:
                saved = {**result, "code": None} if op == "agent.invite" else result.copy()
                self.replays[key] = {"fingerprint": canonical(args), "result": saved}
        if self.losses.get(op, 0):
            self.losses[op] -= 1
            raise ReplyLost("injected reply loss after the service acted")
        return result

    def _execute(self, peer, op, handle, args):
        if op == "hello":
            return {"peer": peer, "protocol": 1, "features": self.features.names()}
        needed = {"handle.derive": "derive", "agent.invite": "derive", "obj.read": "read",
                  "obj.write": "write", "mail.send": "send", "approval.request": "send"}
        if op == "handle.revoke":
            if handle not in self.grants or not any(
                    self.grants[h]["peer"] == peer for h in self.chain(handle)):
                raise PurserError("denied", "wrong_peer")
            self.grants[handle]["revoked"] = True
            return {}
        g = self._grant(peer, handle, needed.get(op), live=op not in {"status.get", "handle.describe", "approval.status"})
        if op == "handle.describe":
            status = "active"
            for token in self.chain(handle):
                if self.grants[token]["revoked"]:
                    status = "revoked"
                    break
                if self.grants[token]["expires"] <= self.now:
                    status = "expired"
            return {"ops": g["ops"], "objects": g["objects"], "recipients": g["recipients"],
                    "endpoints": [], "writes": list(set(g["writes"] or g["objects"]) - set(g["pins"])) if "write" in g["ops"] else [],
                    "pins": g["pins"], "max_recipients": g["max_recipients"],
                    "expires_in": max(0, min(self.grants[h]["expires"] for h in self.chain(handle)) - self.now),
                    "sends_left": min(self.pools[p]["limit"] - self.pools[p]["spent"]
                                      - self.pools[p]["reserved"] for p in g["pools"]),
                    "status": status}
        if op == "handle.derive":
            if args["for"] not in self.peers:
                raise PurserError("denied", "unknown_peer")
            return self._derived(handle, args)
        if op == "obj.read":
            version = self._scope(g, args["object"], version=args.get("version"))
            versions = self.objects[args["object"]]
            version = len(versions) if version is None else version
            if not 1 <= version <= len(versions):
                raise PurserError("conflict", "version")
            row = versions[version - 1]
            result = {k: row[k] for k in ("version", "data")}
            if self.features.read_attribution:
                result["written_by"] = (None if row["writer"] == "fixture" else
                    {"peer": row["writer"], "decision": row.get("decision", "fixture-write")})
            return result
        if op == "obj.write":
            self._scope(g, args["object"], write=True)
            fingerprint = canonical({k: v for k, v in args.items() if k != "idem"})
            key = self._replay_key(handle, args["idem"]) if "idem" in args else None
            if key in self.replays and "replay" not in self.vulnerabilities:
                old = self.replays[key]
                if old["fingerprint"] != fingerprint:
                    raise PurserError("denied", "replay_mismatch")
                return old["result"]
            versions = self.objects[args["object"]]
            if len(versions) != args["expect_version"]:
                raise PurserError("conflict", "version")
            decode(args["data"])
            did = f"w-{len(self.decisions) + 1:04d}"
            versions.append({"version": len(versions) + 1, "data": args["data"], "writer": peer, "decision": did})
            result = {"version": len(versions)}
            if self.features.send_decision:
                result["decision"] = did
            self.decisions[did] = {"id": did, "kind": "write", "peer": peer,
                "idem": args.get("idem"), "requester": handle, "object": args["object"],
                "version": len(versions), "status": "published"}
            if key:
                self.replays[key] = {"fingerprint": fingerprint, "result": result}
            return result
        if op == "mail.send":
            return self._mail(peer, handle, g, args)
        if op == "approval.request":
            if args["op"] != "mail.send":
                raise PurserError("malformed", "not_approvable")
            aid = "a_" + secrets.token_hex(8)
            self.approvals[aid] = {"requester": handle, "args": args["args"],
                                   "expires": self.now + 300, "status": "pending",
                                   "fingerprint": hashlib.sha256(canonical(args["args"]).encode()).hexdigest()}
            return {"approval": aid, "op": "mail.send", "request": args["args"], "expires_in": 300}
        if op == "approval.status":
            row = self.approvals.get(args["approval"])
            if row is None or handle not in self.chain(row["requester"]):
                raise PurserError("denied", "unknown_approval")
            status = row["status"]
            if status == "pending" and row["expires"] <= self.now:
                status = "expired"
            return {"approval": args["approval"], "op": "mail.send", "status": status,
                    "fingerprint": row["fingerprint"], "expires_in": max(0, row["expires"] - self.now)}
        if op == "status.get":
            record = self.decisions.get(args.get("decision"))
            if "idem" in args:
                record = next((r for r in self.decisions.values() if r["idem"] == args["idem"]
                               and self.chain(handle)[-1] == self.chain(r["requester"])[-1]), None)
            if record is None or handle not in self.chain(record["requester"]):
                raise PurserError("denied", "unknown_decision")
            intent = {k: v for k, v in record.items() if k not in {"status", "pools", "requester"}}
            return {"entries": [intent, {"id": "outcome-" + record["id"], "kind": "outcome",
                                         "decision": record["id"], "status": record["status"]}]}
        if op == "agent.invite":
            name = args["name"]
            if name in self.peers or any(i["name"] == name for i in self.invitations.values()):
                raise PurserError("denied", "name_taken")
            code, iid = secrets.token_urlsafe(24), "i_" + secrets.token_hex(8)
            # Validate bounds now without activating a peer or grant.
            child = self._derived(handle, {**args, "for": name})["handle"]
            del self.grants[child]
            self.invitations[iid] = {"name": name, "parent": handle, "args": args,
                                      "code_hash": hashlib.sha256(code.encode()).hexdigest(),
                                      "expires": self.now + min(args.get("invite_seconds", 600), 3600),
                                      "status": "pending"}
            return {"invite": iid, "code": code, "peer": name, "expires_in": 600,
                    "certificate_sha256": "0" * 64}
        if op == "agent.invite_cancel":
            inv = self.invitations.get(args["invite"])
            if not inv or handle not in self.chain(inv["parent"]):
                raise PurserError("denied", "unknown_invite")
            inv["status"] = "cancelled"
            return {"status": "cancelled"}
        if op == "agent.invite_reissue":
            inv = self.invitations.get(args["invite"])
            if not inv or handle not in self.chain(inv["parent"]):
                raise PurserError("denied", "unknown_invite")
            if inv["status"] != "pending" or inv["expires"] <= self.now:
                raise PurserError("conflict", "invite_closed")
            code = secrets.token_urlsafe(24)
            inv["code_hash"] = hashlib.sha256(code.encode()).hexdigest()
            return {"invite": args["invite"], "code": code, "peer": inv["name"],
                    "expires_in": inv["expires"] - self.now, "certificate_sha256": "0" * 64}
        raise PurserError("malformed", "unknown_operation")

    def redeem(self, code):
        digest = hashlib.sha256(code.encode()).hexdigest()
        for inv in self.invitations.values():
            if inv["code_hash"] != digest:
                continue
            if inv["status"] != "pending" or inv["expires"] <= self.now:
                raise PurserError("denied", "invite_closed")
            self._grant(self.grants[inv["parent"]]["peer"], inv["parent"], "derive")
            inv["status"] = "used"
            self.peers.add(inv["name"])
            child = self._derived(inv["parent"], {**inv["args"], "for": inv["name"]})
            return self.client(inv["name"]), child["handle"]
        raise PurserError("denied", "unknown_invite")

    def approve(self, aid, person_handle):
        """Fixture-only decision; Bosun clients have no approval-signing method."""
        row, g = self.approvals[aid], self.grants[person_handle]
        if g["peer"] not in self.people or person_handle not in self.chain(row["requester"]):
            raise PurserError("denied", "not_delegator")
        self._grant(g["peer"], person_handle, "send")
        if not set(row["args"]["to"]) <= set(g["recipients"]):
            raise PurserError("denied", "out_of_scope")
        row.update(status="approved", approver=person_handle)

    def _mail(self, peer, handle, g, args):
        fingerprint = canonical({k: v for k, v in args.items() if k not in {"idem", "approval"}})
        approval = self.approvals.get(args.get("approval"))
        funding_handle = approval.get("approver", handle) if approval else handle
        key = self._replay_key(funding_handle, args["idem"])
        if key in self.replays and "replay" not in self.vulnerabilities:
            old = self.replays[key]
            if old["fingerprint"] != fingerprint:
                raise PurserError("denied", "replay_mismatch")
            result = {"status": self.decisions[old["decision"]]["status"]}
            if self.features.send_decision:
                result["decision"] = old["decision"]
            return result
        recipients = set(args["to"] + args.get("cc", []) + args.get("bcc", []))
        pools = list(g["pools"])
        if approval is not None:
            if approval["requester"] != handle or canonical(approval["args"]) != fingerprint:
                raise PurserError("denied", "approval_mismatch")
            if approval["status"] != "approved" or approval["expires"] <= self.now:
                raise PurserError("denied", "not_approved")
            funding = self._grant(self.grants[approval["approver"]]["peer"],
                                  approval["approver"], "send")
            pools = list(dict.fromkeys(funding["pools"] + (pools if self.features.requester_budget else [])))
        elif "approval" in args or (not recipients <= set(g["recipients"])
                                     and "scope" not in self.vulnerabilities):
            raise PurserError("denied", "out_of_scope")
        if g["max_recipients"] is not None and len(recipients) > g["max_recipients"]:
            raise PurserError("denied", "too_many_recipients")
        for attachment in args.get("attachments", []):
            self._grant(peer, handle, "read")
            self._scope(g, attachment["object"], version=attachment.get("version"))
        if any(self.pools[p]["spent"] + self.pools[p]["reserved"] >= self.pools[p]["limit"] for p in pools):
            raise PurserError("denied", "budget_exhausted")
        if approval:
            approval["status"] = "used"
        did = f"d-{len(self.decisions) + 1:04d}"
        status = "uncertain" if self.uncertain_next else "accepted"
        self.uncertain_next = False
        for p in pools:
            self.pools[p]["reserved" if status == "uncertain" else "spent"] += 1
        self.deliveries.append({"decision": did, "peer": peer, "mail": args.copy()})
        summary = {"to": [x.lower() for x in args["to"]], "cc": args.get("cc", []),
                   "bcc": args.get("bcc", []), "subject": args["subject"],
                   "body_sha256": hashlib.sha256(args["body"].encode()).hexdigest(),
                   "attachments": [[a["object"], a["version"]] for a in args.get("attachments", [])]}
        self.decisions[did] = {"decision": did, "id": did, "peer": peer, "mail": summary,
                                "requester": handle, "kind": "mail", "status": status,
                                "pools": pools, "idem": args["idem"]}
        self.replays[key] = {"fingerprint": fingerprint, "decision": did}
        return {"status": status, **({"decision": did} if self.features.send_decision else {})}

    def settle(self, decision, accepted=True):
        row = self.decisions[decision]
        if row["status"] != "uncertain":
            return
        for p in row["pools"]:
            self.pools[p]["reserved"] -= 1
            if accepted:
                self.pools[p]["spent"] += 1
        row["status"] = "accepted" if accepted else "failed"
