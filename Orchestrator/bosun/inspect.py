"""Read-only inspection through the coordinator's own Purser session."""

import argparse
import hashlib
import json
from pathlib import Path

from .client import PurserError, ReplyLost, Unsupported, WireClient, decode
from .ledger import Ledger
from .mail_evidence import mail_facts

VULNERABILITIES = frozenset({"known_effects_only"})
MAX_EFFECT_PAGES = 100


def tree_view(coordinator, handle):
    tree = coordinator.tree(handle)
    if not isinstance(tree.get("chain"), list) or not isinstance(tree.get("grants"), list) or not tree["grants"]:
        raise ValueError("invalid handle.tree reply")
    seen = set()
    for grant in tree["grants"]:
        gid, parent = grant.get("grant"), grant.get("parent")
        if (not isinstance(gid, str) or gid in seen or not isinstance(grant.get("holder"), str)
                or (parent is None and seen) or (parent is not None and parent not in seen)):
            raise ValueError("invalid lineage order")
        seen.add(gid)
    return tree


def assigned_effects(ledger, run):
    """IDs actually dispatched in assignments or explicit effect commands."""
    assigned, peers = {}, {}
    for row in ledger.all("SELECT * FROM outbox WHERE run=?", (run,)):
        parts = row["id"].split(":")
        if len(parts) < 4 or parts[1] not in {"analyst_a", "analyst_b", "assembler", "sender"}:
            continue
        role, generation = parts[1], int(parts[2])
        args = json.loads(row["request"])["args"]
        if row["method"] == "derive" and "for" in args and generation:
            peers[args["for"]] = role
        if row["state"] == "pending":
            continue
        if row["method"] == "assign":
            peers[row["peer"]] = role
            assigned[args["idem"]] = (role, generation, row["peer"])
            for k in range(1, (args.get("model") or {}).get("calls", 0) + 1):
                assigned[f"{args['idem']}:model:{k}"] = (role, generation, row["peer"])
        elif row["method"] in {"write", "mail", "compute"} and args.get("idem"):
            assigned[args["idem"]] = (role, generation, row["peer"])
    return assigned, peers


def listed_evidence(ledger, coordinator, run, role):
    result = {"source": "Purser effects.list", "accepted": [], "unresolved": [], "settled": [], "unavailable": []}
    assigned, peers = assigned_effects(ledger, run)
    run_row = ledger.one("SELECT handle FROM runs WHERE id=?", (run,))
    scopes = [(run_row["handle"], None)] if run_row["handle"] else []
    for row in ledger.all("SELECT * FROM outbox WHERE run=? AND id LIKE ?", (run, "%:model-allowance")):
        name = row["id"].split(":")[1]
        if role and name != role:
            continue
        reply = json.loads(row["reply"]) if row["reply"] else {}
        if reply.get("handle"):
            scopes.append((reply["handle"], name))
        elif row["state"] != "pending":
            result["unavailable"].append({"scope": row["id"], "reason": "model allowance issuance unresolved"})
    seen = set()
    for handle, pool_role in scopes:
        try:
            tree = tree_view(coordinator, handle)
            owners = {}
            for g in tree["grants"]:
                owners[g["grant"]] = peers.get(g["holder"], owners.get(g["parent"], pool_role))
            after, cursors, scope_seen = None, set(), set()
            for _ in range(MAX_EFFECT_PAGES):
                page = coordinator.effects(handle, after=after, limit=200)
                if not isinstance(page.get("effects"), list) or "next" not in page:
                    raise ValueError("invalid effects.list reply")
                for entry in page["effects"]:
                    did, status, op = entry.get("decision"), entry.get("status"), entry.get("op")
                    if (not isinstance(did, str) or did in scope_seen
                            or op not in {"obj.write", "http.send", "op.call", "mail.send", "dispatch.send"}
                            or status not in {"in_flight", "uncertain", "accepted", "failed", "cancelled", "published", "not_published"}):
                        raise ValueError("invalid effect entry")
                    scope_seen.add(did)
                    actor = entry.get("requester_grant", entry.get("grant"))
                    if actor not in owners:
                        raise ValueError("effect is outside the inspected subtree")
                    expected = (None if op == "obj.write" else "held" if status in {"in_flight", "uncertain"}
                                else "spent" if status == "accepted" else "released")
                    if "reservation" not in entry or entry["reservation"] != expected:
                        raise ValueError("invalid effect reservation")
                    owner = owners.get(actor, peers.get(entry.get("holder"), pool_role))
                    if role and owner != role:
                        continue
                    if did in seen:
                        continue
                    seen.add(did)
                    known = assigned.get(entry.get("idem"))
                    known = known if known and known[2] == entry.get("holder") else None
                    fact = {**entry, "step": owner, "generation": known[1] if known else None,
                            "assignment": "assigned" if known else "unassigned", "source": "Purser effects.list",
                            "classification_source": "coordinator ledger"}
                    result["accepted" if status == "accepted" else "unresolved" if status in {"in_flight", "uncertain"} else "settled"].append(fact)
                cursor = page["next"]
                if cursor is None:
                    break
                if (not isinstance(cursor, str) or cursor in cursors or not page["effects"]
                        or cursor != page["effects"][-1]["decision"]):
                    raise ValueError("invalid effects.list cursor")
                cursors.add(cursor)
                after = cursor
            else:
                raise ValueError("effect enumeration limit reached; evidence is incomplete")
        except (PurserError, ReplyLost, Unsupported, ValueError, KeyError, TypeError) as exc:
            result["unavailable"].append({"scope": label(handle), "reason": str(exc)})
    return result


def label(handle):
    return hashlib.sha256(handle.encode()).hexdigest()[:12] if handle else None


def effect_evidence(ledger, coordinator, run, role=None, *, vulnerabilities=()):
    if set(vulnerabilities) - VULNERABILITIES:
        raise ValueError("unknown inspector vulnerable control")
    row = ledger.one("SELECT config FROM runs WHERE id=?", (run,))
    if not row:
        raise ValueError("unknown run")
    if coordinator.features.lineage_view and "known_effects_only" not in vulnerabilities:
        result = listed_evidence(ledger, coordinator, run, role)
        return mail_details(result, coordinator, json.loads(row["config"]))
    config = json.loads(row["config"])
    result = {"source": "Purser", "accepted": [], "unresolved": [], "settled": [], "unavailable": []}
    attempts = ledger.all("SELECT * FROM attempts WHERE run=? ORDER BY step,generation", (run,))
    for attempt in attempts:
        name, generation = attempt["step"], attempt["generation"]
        if role and role != name:
            continue
        prefix = f"{run}:{name}:{generation}:"
        ids = [prefix + ("mail" if name == "sender" else "write")]
        if "model" in json.loads(attempt["handles"]):
            ids += [prefix + f"write:model:{k}" for k in range(1, config["model_calls"] + 1)]
        for idem in ids:
            if not coordinator.features.status_by_idem:
                # No lookup contract: only a never-dispatched attempt is known safe.
                ambiguous = ledger.one("SELECT id FROM outbox WHERE run=? AND id LIKE ? AND method IN ('compute','write','mail') "
                                       "AND state IN ('sending','uncertain','needs_reconciliation')", (run, prefix + "%"))
                if ambiguous or "model" in json.loads(attempt["handles"]):
                    result["unavailable"].append({"idem": idem, "reason": "status_by_idem not advertised"})
                continue
            try:
                entries = coordinator.status(config["parent"], idem=idem)["entries"]
            except PurserError as exc:
                if exc.reason != "unknown_decision":
                    result["unavailable"].append({"idem": idem, "reason": str(exc)})
                continue
            except (ReplyLost, Unsupported) as exc:
                result["unavailable"].append({"idem": idem, "reason": str(exc)})
                continue
            head = next((e for e in entries if e.get("kind") in {"http", "mail", "write", "send"}
                         and (e.get("idem") == idem or (e.get("kind") == "write" and idem.endswith(":write")))), None)
            if not head:
                result["unavailable"].append({"idem": idem, "reason": "missing effect intent"})
                continue
            outcomes = [e for e in entries if e.get("kind") == "outcome" and e.get("decision") == head["id"]]
            status = outcomes[-1].get("status") if outcomes else "uncertain"
            fact = {"idem": idem, "step": name, "generation": generation, "decision": head["id"],
                    "kind": head["kind"], "status": status, "intent": head}
            bucket = "accepted" if status == "accepted" else "settled" if status in {"failed", "cancelled", "published", "not_published"} else "unresolved"
            fact["reservation"] = "held" if bucket == "unresolved" and head["kind"] != "write" else "none"
            result[bucket].append(fact)
    return mail_details(result, coordinator, config)


def mail_details(result, coordinator, config):
    """effects.list carries no receipt: look it up using the coordinator's own handle."""
    facts = result["accepted"] + result["unresolved"] + result["settled"]
    for fact in facts:
        if fact.get("op") != "mail.send" and fact.get("kind") != "mail":
            continue
        try:
            if not coordinator.features.send_decision and not coordinator.features.status_by_idem:
                raise Unsupported("mail status lookup not advertised")
            entries = coordinator.status(config["parent"], decision=fact["decision"])["entries"]
            intent = next((e for e in entries if e.get("id") == fact["decision"] and e.get("kind") == "mail"), None)
            if intent is None or (fact.get("idem") and intent.get("idem") != fact["idem"]):
                raise ValueError("mail intent mismatch")
            details = mail_facts(entries, fact["decision"], config.get("mail_lookup"))
            fact.update({k: v for k, v in details.items() if k != "source"})
            fact["evidence_source"] = details["source"]
            fact["reservation"] = "spent" if details["status"] == "accepted" else "held" if details["status"] == "uncertain" else "released"
        except (PurserError, ReplyLost, Unsupported, ValueError, KeyError, TypeError) as exc:
            fact["mail_evidence_unavailable"] = str(exc)
    for bucket in ("accepted", "unresolved", "settled"):
        result[bucket] = [f for f in facts if (
            "accepted" if f["status"] == "accepted" else "unresolved" if f["status"] in {"uncertain", "in_flight"} else "settled") == bucket]
    return result


def inspect_run(ledger, coordinator, run, *, vulnerabilities=()):
    row = ledger.one("SELECT * FROM runs WHERE id=?", (run,))
    if not row:
        raise ValueError("unknown run")
    config = json.loads(row["config"])
    result = {"run": run, "state": row["state"], "source": "coordinator ledger",
              "model_destination": config.get("model_endpoint") or config.get("model_operation") or None,
              "steps": [], "delegation": [], "artifacts": [], "authority": []}
    result["timing"] = coordinator.timing.describe()
    handles = {config["parent"]: "source", **({row["handle"]: "run"} if row["handle"] else {})}
    for command in ledger.all("SELECT * FROM outbox WHERE run=? AND method='derive'", (run,)):
        request = json.loads(command["request"])
        reply = json.loads(command["reply"]) if command["reply"] else {}
        child = reply.get("handle")
        result["delegation"].append({"source": "coordinator ledger", "command": command["id"],
            "parent": label(request["handle"]), "child": label(child),
            "holder": request["args"].get("for"), "bounds": {k: v for k, v in request["args"].items() if k not in {"for", "idem"}}})
        if child:
            handles[child] = command["id"]
    live_tree = None
    if coordinator.features.lineage_view:
        try:
            live_tree = tree_view(coordinator, config["parent"])
            result["lineage"] = {"source": "Purser handle.tree", **live_tree}
            for grant in live_tree["grants"]:
                result["authority"].append({"source": "Purser handle.tree", "grant": grant["grant"],
                    "name": "source" if grant["parent"] is None else grant["holder"], "limits": grant})
        except (PurserError, ReplyLost, Unsupported, ValueError, KeyError, TypeError) as exc:
            result["lineage"] = {"source": "Purser handle.tree", "unavailable": str(exc)}
    for handle, name in (handles.items() if not coordinator.features.lineage_view else []):
        fact = {"handle": label(handle), "name": name, "source": "Purser"}
        try:
            fact["limits"] = coordinator.describe(handle)
        except (PurserError, ReplyLost, Unsupported) as exc:
            fact["unavailable"] = str(exc)
        result["authority"].append(fact)
    for step in ledger.all("SELECT * FROM steps WHERE run=? ORDER BY rowid", (run,)):
        pause = ledger.one("SELECT reason,generation FROM pauses WHERE run=? AND step=? ORDER BY generation DESC LIMIT 1", (run, step["name"])) if ledger.has_table("pauses") else None
        assignment = ledger.one("SELECT request FROM outbox WHERE id=?", (f"{run}:{step['name']}:{step['generation']}:assign",))
        attempt_handles = []
        for attempt in (ledger.all("SELECT generation,handles FROM attempts WHERE run=? AND step=? ORDER BY generation", (run, step["name"])) if not coordinator.features.lineage_view else []):
            for kind, handle in json.loads(attempt["handles"]).items():
                sample = ledger.one("SELECT reply FROM outbox WHERE id=?", (f"{run}:{step['name']}:{attempt['generation']}:current-{kind}",))
                attempt_handles.append({"generation": attempt["generation"], "kind": kind, "handle": label(handle),
                    "last_limits": json.loads(sample["reply"]) if sample and sample["reply"] else None,
                    "source": "worker-reported (last handle.describe via worker connection; may be stale)"})
        if live_tree:
            _, peers = assigned_effects(ledger, run)
            attempt_handles = [{"grant": g["grant"], "parent": g["parent"], "limits": g,
                                "source": "Purser handle.tree"}
                               for g in live_tree["grants"] if peers.get(g["holder"]) == step["name"]]
        result["steps"].append({**step, "source": "coordinator ledger", "last_pause": pause, "handles": attempt_handles,
            "selected_inputs": json.loads(assignment["request"])["args"]["inputs"] if assignment else None})
    for artifact in ledger.all("SELECT * FROM artifacts WHERE run=?", (run,)):
        fact = {**artifact, "source": "coordinator ledger (verified through Purser)"}
        saved = ledger.one("SELECT written_by FROM artifact_evidence WHERE run=? AND step=? AND generation=?",
                           (run, artifact["step"], artifact["generation"])) if ledger.has_table("artifact_evidence") else None
        fact["written_by"] = json.loads(saved["written_by"]) if saved else None
        fact["worker_claim"] = {"source": "worker-reported", "object": artifact["object"], "version": artifact["version"], "digest": artifact["digest"]}
        result["artifacts"].append(fact)
    result["effects"] = effect_evidence(ledger, coordinator, run, vulnerabilities=vulnerabilities)
    result["limits"] = ([] if coordinator.features.lineage_view else ["Delegation above the source grant is not exposed by handle.describe.",
        "A coordinator cannot describe worker-bound handles (wrong_peer); their live limits require ancestor-scoped describe support.",
        "Unknown decisions mean no visible record, not proof that a live worker has stopped."])
    return result


def main(argv=None):
    from .channel import read_bundle
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ledger", type=Path, required=True)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--run", required=True)
    args = parser.parse_args(argv)
    config = read_bundle(args.config)
    client = WireClient(config["address"], config["pin"], config["peer"], decode(config["key"]),
                        effect_seconds=config.get("effect_seconds"))
    ledger = Ledger(args.ledger, read_only=True)
    try:
        client.negotiate()
        print(json.dumps(inspect_run(ledger, client, args.run), indent=2))
    finally:
        client.close()
        ledger.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
