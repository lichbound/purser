"""Read-only inspection through the coordinator's own Purser session."""

import argparse
import hashlib
import json
from pathlib import Path

from .client import PurserError, ReplyLost, Unsupported, WireClient, decode
from .ledger import Ledger


def label(handle):
    return hashlib.sha256(handle.encode()).hexdigest()[:12] if handle else None


def effect_evidence(ledger, coordinator, run, role=None):
    row = ledger.one("SELECT config FROM runs WHERE id=?", (run,))
    if not row:
        raise ValueError("unknown run")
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
    return result


def inspect_run(ledger, coordinator, run):
    row = ledger.one("SELECT * FROM runs WHERE id=?", (run,))
    if not row:
        raise ValueError("unknown run")
    config = json.loads(row["config"])
    result = {"run": run, "state": row["state"], "source": "coordinator ledger",
              "model_destination": config.get("model_endpoint") or None,
              "steps": [], "delegation": [], "artifacts": [], "authority": []}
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
    for handle, name in handles.items():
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
        for attempt in ledger.all("SELECT generation,handles FROM attempts WHERE run=? AND step=? ORDER BY generation", (run, step["name"])):
            for kind, handle in json.loads(attempt["handles"]).items():
                sample = ledger.one("SELECT reply FROM outbox WHERE id=?", (f"{run}:{step['name']}:{attempt['generation']}:current-{kind}",))
                attempt_handles.append({"generation": attempt["generation"], "kind": kind, "handle": label(handle),
                    "last_limits": json.loads(sample["reply"]) if sample and sample["reply"] else None,
                    "source": "worker-reported (last handle.describe via worker connection; may be stale)"})
        result["steps"].append({**step, "source": "coordinator ledger", "last_pause": pause, "handles": attempt_handles,
            "selected_inputs": json.loads(assignment["request"])["args"]["inputs"] if assignment else None})
    for artifact in ledger.all("SELECT * FROM artifacts WHERE run=?", (run,)):
        fact = {**artifact, "source": "coordinator ledger (verified through Purser)"}
        saved = ledger.one("SELECT written_by FROM artifact_evidence WHERE run=? AND step=? AND generation=?",
                           (run, artifact["step"], artifact["generation"])) if ledger.has_table("artifact_evidence") else None
        fact["written_by"] = json.loads(saved["written_by"]) if saved else None
        fact["worker_claim"] = {"source": "worker-reported", "object": artifact["object"], "version": artifact["version"], "digest": artifact["digest"]}
        result["artifacts"].append(fact)
    result["effects"] = effect_evidence(ledger, coordinator, run)
    result["limits"] = ["Delegation above the source grant is not exposed by handle.describe.",
        "A coordinator cannot describe worker-bound handles (wrong_peer); their live limits require ancestor-scoped describe support.",
        "Unknown decisions mean no visible record, not proof that a live worker has stopped."]
    return result


def main(argv=None):
    from .channel import read_bundle
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ledger", type=Path, required=True)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--run", required=True)
    args = parser.parse_args(argv)
    config = read_bundle(args.config)
    client = WireClient(config["address"], config["pin"], config["peer"], decode(config["key"]))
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
