"""Read-only run measurements, using the coordinator's ledger and own Purser session."""

import argparse
from collections import Counter
import json
from pathlib import Path
import time

from .client import PurserError, ReplyLost, Unsupported, WireClient, decode
from .inspect import inspect_run
from .ledger import Ledger

LEDGER = "coordinator ledger event history (host wall clock; includes waits and downtime)"


def unavailable(reason):
    return {"value": None, "unavailable": reason}


def span(start, end):
    if start is None:
        return unavailable("timing history not recorded")
    if end < start:
        return unavailable("coordinator wall clock moved backwards")
    return {"value": end - start, "source": LEDGER}


def history(ledger, run):
    if not ledger.has_table("events"):
        return []
    return [{**e, "detail": json.loads(e["detail"])}
            for e in ledger.all("SELECT * FROM events WHERE run=? ORDER BY seq", (run,))]


def effect_history(events, decision, idem, coordinator_peer):
    """Observation times, never invented gateway event timestamps."""
    observations = []
    for event in events:
        if event["kind"] != "outbox":
            continue
        reply = event["detail"].get("reply")
        reply = json.loads(reply) if reply else {}
        if event["subject"] == idem and (reply.get("status") == "uncertain" or event["state"] == "uncertain"):
            observations.append((event["at"], "uncertain"))
        # A status reply can contain the entire history; only its last outcome
        # is observed *now*. Earlier journal records carry no timestamps.
        # Mail replies are worker reports, including any source labels they
        # claim. Only the coordinator's own status lookup observes settlement.
        if event["detail"].get("method") != "status" or event["detail"].get("peer") != coordinator_peer:
            continue
        outcomes = [e for e in reply.get("entries", [])
                    if e.get("kind") == "outcome" and e.get("decision") == decision]
        if outcomes:
            observations.append((event["at"], outcomes[-1]["status"]))
    return observations


def run_metrics(ledger, coordinator, run, *, now=None):
    """No writes, worker impersonation, recovery, reconcile, or control operations."""
    now = time.time() if now is None else now
    snapshot = inspect_run(ledger, coordinator, run)
    events = history(ledger, run)
    commands = ledger.all("SELECT * FROM outbox WHERE run=? ORDER BY rowid", (run,))
    run_events = [e for e in events if e["kind"] == "runs"]
    created = next((e["at"] for e in run_events if e["state"] == "ready"), None)
    finished = next((e for e in run_events if e["state"] in {"complete", "stopped"}), None)
    complete = any(e["state"] == "complete" for e in run_events) or snapshot["state"] == "complete"
    outcome = "complete" if complete else "stopped" if snapshot["state"] == "stopped" else "paused"
    result = {"run": run, "outcome": {"status": outcome, "current_state": snapshot["state"],
              "source": "coordinator ledger", "wall_seconds": span(created, finished["at"] if finished else now),
              "steps": []}, "limits": [
        "Purser journal records have no timestamps: exact approval latency and unresolved-effect duration are unavailable; observed intervals are labeled.",
        "Worker-internal reads are not exposed by Purser; ledger reads are only a recorded subset.",
        "Host wall time is observational, not Purser authority time; clock corrections can affect durations."]}
    replacements = [e for e in events if e["kind"] == "replacement"]
    recoveries = {e["subject"] for e in events if e["kind"] == "recovery"}
    pauses = ledger.summary(run)["pauses"]
    result["interventions"] = {"source": "coordinator ledger", "pauses": pauses,
        "operator_pauses": sum(not p["automatic"] and not any(
            cid.startswith(f"{run}:{p['step']}:{p['generation']}:") for cid in recoveries) for p in pauses),
        "replacements": dict(Counter(e["state"] for e in replacements)),
        "recoveries": len(recoveries), "recovered_commands": sorted(recoveries),
        "history_available": created is not None}
    if created is None:
        result["interventions"].update(operator_pauses=None, replacements=None, recoveries=None,
                                        unavailable="event history not recorded for this run")

    approvals = []
    config = json.loads(ledger.one("SELECT config FROM runs WHERE id=?", (run,))["config"])
    for command in commands:
        if command["method"] != "approval_request":
            continue
        reply = json.loads(command["reply"]) if command["reply"] else {}
        aid = reply.get("approval")
        fact = {"command": command["id"], "approval": aid, "source": "coordinator ledger"}
        if aid and coordinator.features.approval_status:
            try:
                fact.update(status=coordinator.approval_status(config["parent"], aid)["status"],
                            status_source="Purser approval.status through coordinator connection")
            except (PurserError, ReplyLost, Unsupported) as exc:
                fact["status_unavailable"] = str(exc)
        else:
            fact["status_unavailable"] = "approval_status not advertised or request reply missing"
        request_at = next((e["at"] for e in events if e["kind"] == "outbox"
                           and e["subject"] == command["id"] and e["state"] == "sending"), None)
        observed = []
        approved_seen = fact.get("status") in {"approved", "used"}
        for e in events:
            if (e["kind"] == "outbox" and e["detail"].get("method") == "approval_status"
                    and e["detail"].get("peer") == coordinator.peer):
                answer = json.loads(e["detail"].get("reply") or "{}")
                if answer.get("approval") == aid and answer.get("status") in {"approved", "declined", "expired", "used", "voided"}:
                    observed.append(e["at"])
                    approved_seen = approved_seen or answer["status"] in {"approved", "used"}
        fact["ever_approved"] = True if approved_seen else False if fact.get("status") in {"pending", "declined"} else None
        fact["request_to_decision_observed_seconds"] = (span(request_at, observed[0]) if observed
            else unavailable("decision not observed in ledger; gateway decision timestamps unavailable"))
        approvals.append(fact)
    statuses = Counter(a.get("status", "unavailable") for a in approvals)
    confirmed = sum(a["approval"] is not None for a in approvals)
    unknown_requests = sum(c["method"] == "approval_request" and c["state"] in {"sending", "uncertain", "needs_reconciliation"}
                           and not c["reply"] for c in commands)
    approved = sum(a["ever_approved"] is True for a in approvals)
    result["approvals"] = {"requested": confirmed if not unknown_requests else None, "confirmed_requested": confirmed,
        "requests_unresolved": unknown_requests,
        "approved": approved if all(a["ever_approved"] is not None for a in approvals) else None,
        "approved_observed": approved, "denied": statuses["declined"] if not statuses["unavailable"] else None,
        "expired": statuses["expired"] if not statuses["unavailable"] else None,
        "pending": statuses["pending"], "voided": statuses["voided"],
        "unavailable": statuses["unavailable"], "source": "ledger requests and Purser approval.status", "items": approvals}

    evidence = snapshot["effects"]
    enumeration_complete = coordinator.features.lineage_view and not evidence["unavailable"]
    effects = evidence["accepted"] + evidence["settled"] + evidence["unresolved"]
    measured = []
    for effect in effects:
        fact = dict(effect)
        entries = []
        try:
            if not coordinator.features.send_decision and not coordinator.features.status_by_idem:
                raise Unsupported("status lookup not advertised")
            entries = coordinator.status(config["parent"], decision=effect["decision"])["entries"]
        except (PurserError, ReplyLost, Unsupported) as exc:
            fact["history_unavailable"] = str(exc)
        observations = effect_history(events, effect["decision"], effect.get("idem"), coordinator.peer)
        first = next((at for at, status in observations if status == "uncertain"), None)
        was_uncertain = effect["status"] == "uncertain" or first is not None or any(
            e.get("kind") == "outcome" and e.get("status") == "uncertain" for e in entries)
        fact["ever_uncertain"] = was_uncertain if entries or was_uncertain else None
        if was_uncertain:
            settled = next((at for at, status in observations if first is not None and at >= first
                            and status in {"accepted", "failed", "cancelled", "published", "not_published"}), None)
            fact["still_held"] = effect["reservation"] == "held"
            fact["unresolved_observed_seconds"] = (span(first, settled if settled is not None else now)
                if settled is not None or fact["still_held"] else unavailable("settlement not observed in ledger"))
            fact["exact_unresolved_seconds"] = unavailable("gateway timestamps unavailable")
        measured.append(fact)
    result["effects"] = {"counts": dict(Counter(e["status"] for e in effects)), "items": measured,
        "source": evidence["source"], "unavailable": evidence["unavailable"],
        "complete": enumeration_complete,
        "coverage": "complete lineage" if enumeration_complete else "partial evidence; totals unavailable"}

    scopes = []
    for step in snapshot["steps"]:
        name = step["name"]
        activity = [e for e in events if e["kind"] == "steps" and e["subject"] == name]
        start = next((e["at"] for e in activity if e["state"] == "running"), None)
        end = next((e["at"] for e in activity if (e["detail"].get("effect") == "accepted" if name == "sender"
                    else e["state"] == "result_available")), None)
        duration = span(start, end if end is not None else finished["at"] if finished else now)
        result["outcome"]["steps"].append({"step": name, "wall_seconds": duration, "finished": end is not None})
        used = [e for e in effects if e.get("step") == name]
        grants = [e for e in events if e["kind"] == "scope" and e["subject"].split(":")[0] == name]
        reads = [c for c in commands if c["method"] == "read" and c["state"] == "done"
                 and c["id"].split(":")[1] == name and c["peer"] != coordinator.peer]
        usage = {"writes": sum(e.get("op") == "obj.write" and e["status"] == "published" for e in used),
                 "sends": sum(e.get("op") in {"mail.send", "dispatch.send"} and e["status"] == "accepted" for e in used),
                 "model_calls": sum(e.get("op") in {"http.send", "op.call"} for e in used)}
        scopes.append({"step": name,
            "granted": {"source": "Purser handle.tree", "before_assignment": [e["detail"] for e in grants],
                "current": step["handles"] if coordinator.features.lineage_view else [],
                "unavailable": None if coordinator.features.lineage_view and grants else "initial handle.tree sample unavailable",
                "budget_note": "sends_left is a shared remaining allowance, never summed across grants; endpoints identify model-call authority"},
            "used": {"source": evidence["source"], **{k: v if enumeration_complete else None for k, v in usage.items()},
                "observed_subset": usage if not enumeration_complete else None,
                "reads": {**unavailable("gateway does not advertise read accounting"), "ledger_recorded": len(reads), "source": "coordinator ledger (subset)"},
                "wall_seconds": duration, "complete": enumeration_complete}})
    result["scope"] = scopes
    stopped = next((e for e in events if e["kind"] == "stop_snapshot"), None)
    if stopped:
        saved = stopped["detail"]
        result["after_stop"] = {"source": "coordinator ledger stop snapshot of Purser inspection",
            "observed_at": stopped["at"],
            "authority_ended": [g for g in saved["authority"] if g.get("limits", {}).get("status") in {"revoked", "expired"}],
            "already_accepted": saved["effects"]["accepted"], "still_held_at_stop": saved["effects"]["unresolved"],
            "currently_held": evidence["unresolved"], "unavailable": saved["effects"]["unavailable"]}
    else:
        result["after_stop"] = unavailable("no recorded stop snapshot")
    return result


def metrics(ledger, coordinator, run=None, *, now=None):
    runs = [run] if run is not None else [r["id"] for r in ledger.all("SELECT id FROM runs ORDER BY rowid")]
    items = [run_metrics(ledger, coordinator, r, now=now) for r in runs]
    return {"runs": items, "completion_rate": {"value": sum(r["outcome"]["status"] == "complete" for r in items) / len(items) if items else None,
             "source": "coordinator ledger", "completed": sum(r["outcome"]["status"] == "complete" for r in items), "total": len(items)}}


def main(argv=None):
    from .channel import read_bundle
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ledger", type=Path, required=True)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--run")
    args = parser.parse_args(argv)
    config = read_bundle(args.config)
    client = WireClient(config["address"], config["pin"], config["peer"], decode(config["key"]),
                        effect_seconds=config.get("effect_seconds"))
    ledger = Ledger(args.ledger, read_only=True)
    try:
        client.negotiate()
        print(json.dumps(metrics(ledger, client, args.run), indent=2, allow_nan=False))
    finally:
        client.close()
        ledger.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
