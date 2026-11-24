"""What the operator may read of a running service (D28, phase 2). Read-only.

Each view selects named columns, never `*`: a grant's token (its handle),
a session's or device's key, an invitation's code hash, and a credential's
value never leave the gateway. The journal is shown as recorded; its entries
carry no handle, key, or credential, and mail and HTTP bodies only as hashes.

Every function runs with the broker's lock held by its caller.
"""

from __future__ import annotations

import json

JOURNAL_LIMIT = 500
HELD = {"intent", "in_flight", "uncertain"}


def journal_since(b, after: int = 0, limit: int = 200) -> dict:
    limit = max(1, min(int(limit), JOURNAL_LIMIT))
    rows = b.db.execute("SELECT seq, body FROM journal WHERE seq > ? ORDER BY seq LIMIT ?",
                        (int(after), limit)).fetchall()
    entries = [{"seq": seq, **json.loads(body)} for seq, body in rows]
    last = rows[-1][0] if rows else int(after)
    return {"entries": entries, "last": last, "more": len(rows) == limit}


def grants(b, vulns=()) -> dict:
    now = b.clock.now()
    pools = {pid: {"limit": lim, "reserved": res, "spent": spent} for pid, lim, res, spent in
             b.db.execute("SELECT pid, lim, reserved, spent FROM pools")}
    out = []
    columns = ("gid, parent, holder, ops, objects, recipients, max_recipients, endpoints, writes, "
               "pins, expires_at, revoked, pools, accounts")
    if "operator_reads_tokens" in vulns:
        columns += ", token"
    for row in b.db.execute(f"SELECT {columns} FROM grants ORDER BY rowid"):
        (gid, parent, holder, ops, objects, recipients, max_recipients, endpoints, writes,
         pins, expires_at, revoked, pool_ids, accounts) = row[:14]
        why = b._lost_authority(b._grant(gid))
        entry = {"grant": gid, "parent": parent, "holder": holder, "ops": json.loads(ops),
                 "objects": json.loads(objects), "recipients": json.loads(recipients),
                 "max_recipients": max_recipients, "endpoints": json.loads(endpoints), "accounts": json.loads(accounts),
                 "writes": json.loads(writes) if writes else None, "pins": json.loads(pins),
                 "expires_in": round(max(0.0, expires_at - now), 1),
                 "status": "active" if why is None else why,
                 "pools": {pid: pools.get(pid) for pid in json.loads(pool_ids)}}
        if len(row) > 14:
            entry["token"] = row[14]
        out.append(entry)
    return {"grants": out}


def _facts(b, did: str) -> dict:
    """What the journal holds about one effect: its intent, receipt, service answer, evidence."""
    facts = {}
    for e in b.journal.find(did):
        if e["id"] == did:
            facts.update(kind=e["kind"], peer=e.get("peer"), op=e.get("op") or e["kind"],
                         grant=e.get("grant"), chain=e.get("holders"), account=e.get("account"))
            if "mail" in e:
                facts["mail"] = {k: e["mail"][k] for k in ("to", "cc", "bcc", "subject")}
            if "http" in e:
                facts["http"] = {"method": e["http"]["method"], "url": e["http"]["url"]}
            if "recipient" in e:
                facts["recipient"] = e["recipient"]
            if "approval" in e:
                facts["approval"] = e["approval"]
        elif e["kind"] == "mail_answer":
            facts["receipt"] = e.get("receipt")
        elif e["kind"] == "http_answer":
            facts["service"] = {"status": e.get("http_status"), "answer": e.get("service")}
        elif e["kind"] == "outcome" and e.get("evidence"):
            facts["evidence"] = e["evidence"]
    return facts


def effects(b) -> dict:
    out = []
    for root, idem, target, status, did, pool_ids in b.db.execute(
            "SELECT root, idem, recipient, status, decision, pools FROM sends ORDER BY rowid"):
        reservation = "held" if status in HELD else "spent" if status == "accepted" else "released"
        out.append({"decision": did, "idem": idem, "target": target,
                    "status": "in_flight" if status == "intent" else status,
                    "reservation": reservation, "pools": json.loads(pool_ids), **_facts(b, did)})
    for root, idem, did, status, version in b.db.execute(
            "SELECT root, idem, decision, status, version FROM write_ops ORDER BY rowid"):
        out.append({"decision": did, "idem": idem, "status": status, "version": version,
                    "reservation": "none", **_facts(b, did)})
    return {"effects": out}


def approvals(b) -> dict:
    now = b.clock.now()
    out = []
    for aid, requester, op, status, approver, expires_at, decided_by, summary in b.db.execute(
            "SELECT aid, requester, op, status, approver, expires_at, decided_by, summary "
            "FROM approvals ORDER BY rowid"):
        if status == "pending" and now >= expires_at:  # as approval.status answers it
            status = "expired"
        out.append({"approval": aid, "requester": requester, "op": op, "status": status,
                    "approver": approver, "decided_by": decided_by,
                    "expires_in": round(max(0.0, expires_at - now), 1),
                    "request": json.loads(summary)})
    for body, in b.db.execute("SELECT body FROM root_requests ORDER BY rowid"):
        value = json.loads(body)
        status = value["status"]
        if status == "pending" and now >= value["expires_at"]:
            status = "expired"
        out.append({"approval": value["request"], "requester": value["requester"],
                    "op": "root.grant", "status": status, "approver": value["person"],
                    "decided_by": value.get("device"), "request": value["scope"],
                    "expires_in": round(max(0.0, value["expires_at"] - now), 1)})
    for body, in b.db.execute("SELECT body FROM account_changes ORDER BY rowid"):
        value = json.loads(body)
        status = value["status"]
        if status == "pending" and now >= value["expires_at"]:
            status = "expired"
        out.append({"approval": value["request"], "requester": value["source"],
                    "op": "account." + value["action"], "status": status, "approver": value["owner"],
                    "decided_by": value.get("device"), "request": {"name": value["name"], "settings": value["params"]},
                    "expires_in": round(max(0.0, value["expires_at"] - now), 1)})
    return {"approvals": out}


def agents(b) -> dict:
    now = b.clock.now()
    sessions = [peer for (peer,) in b.db.execute("SELECT peer FROM sessions ORDER BY peer")]
    persons = [peer for (peer,) in b.db.execute("SELECT peer FROM persons ORDER BY peer")]
    devices = [{"device": d, "person": p, "kind": k, "status": s, "added_by": by}
               for d, p, k, s, by in b.db.execute(
                   "SELECT device, peer, kind, status, added_by FROM devices ORDER BY rowid")]
    invites = [{"invite": iid, "peer": peer, "inviter": inviter,
                "status": "expired" if status == "pending" and now >= expires_at else status,
                "expires_in": round(max(0.0, expires_at - now), 1)}
               for iid, peer, inviter, status, expires_at in b.db.execute(
                   "SELECT iid, peer, inviter, status, expires_at FROM invites ORDER BY rowid")]
    recoveries = [{"recovery": rid, "person": peer, "status": status,
                   "ready_in": round(max(0.0, ready_at - b.clock.measured()), 1)}
                  for rid, peer, status, ready_at in b.db.execute(
                      "SELECT rid, peer, status, ready_at FROM recoveries ORDER BY rowid")]
    return {"sessions": sessions, "persons": persons, "devices": devices, "invites": invites,
            "recoveries": recoveries}


def devices(b, vulns=()) -> dict:
    """Every person's devices and their status (D33-C4). Never a key or a credential ID."""
    out = []
    for row in b.db.execute("SELECT device, peer, kind, status, added_by, added_at, credential_id, key, rp_id "
                            "FROM devices ORDER BY rowid").fetchall():
        did, peer, kind, status, added_by, added_at, credential_id, key, rp_id = row
        d = b._device(did)
        shown = status
        if status == "pending" and b._pending_device(peer, did) is None:
            shown = "expired"
        elif status == "active" and not b._device_active(d):
            shown = "revoked"
        entry = {"device": did, "person": peer, "kind": kind, "status": shown, "added_by": added_by,
                 "where": "portal" if rp_id not in (None, "localhost") else "helper"}
        if "pane_shows_device_keys" in vulns:
            entry.update(credential_id=credential_id, key=key.hex() if key else None)
        out.append(entry)
    return {"devices": out}


def summary(b) -> dict:
    """Counts for the health pane."""
    held = b.db.execute("SELECT COUNT(*) FROM sends WHERE status IN ('intent', 'uncertain')").fetchone()[0]
    pending = b.db.execute("SELECT COUNT(*) FROM approvals WHERE status = 'pending'").fetchone()[0]
    pending += sum(json.loads(body)["status"] == "pending" and json.loads(body)["expires_at"] > b.clock.now()
                   for body, in b.db.execute("SELECT body FROM root_requests"))
    pending += sum(json.loads(body)["status"] == "pending" and json.loads(body)["expires_at"] > b.clock.now()
                   for body, in b.db.execute("SELECT body FROM account_changes"))
    roots = b.db.execute("SELECT COUNT(*) FROM grants WHERE parent IS NULL").fetchone()[0]
    total = b.db.execute("SELECT COUNT(*) FROM grants").fetchone()[0]
    denials = b.db.execute("SELECT COUNT(*) FROM journal WHERE body LIKE '%\"kind\": \"deny\"%'").fetchone()[0]
    return {"grants": total, "roots": roots, "effects_held": held, "approvals_pending": pending,
            "denials": denials}


def accounts(b, health=None):
    return {"accounts": [{**a, "health": (health or {}).get(a["name"])} for a in b.accounts.views()]}
