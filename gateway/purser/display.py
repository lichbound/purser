"""What a person is shown when asked to approve: one exact text per approval.

The gateway and the person's device must agree on this text byte for byte.
The device signs a fingerprint of the text it displayed; the gateway
accepts the signature only if that fingerprint matches its own rendering
of the recorded request. A surface that shows the person something else
(a different recipient, a softened summary) produces a signature the
gateway refuses. Whether the device really displayed what it signed is the
device's own guarantee (trusted display, note 30), not the gateway's.
"""

from __future__ import annotations

import difflib
import hashlib

DIFF_LIMIT = 20_000  # bytes per side; larger changes fall back to a preview


def text_diff(old: bytes, new: bytes) -> str | None:
    """A unified diff when both versions are text of reasonable size, else None."""
    if len(old) > DIFF_LIMIT or len(new) > DIFF_LIMIT:
        return None
    try:
        a, b = old.decode("utf-8"), new.decode("utf-8")
    except UnicodeDecodeError:
        return None
    lines = difflib.unified_diff(a.splitlines(), b.splitlines(), "current", "proposed",
                                 lineterm="")
    return "\n".join(lines)


def _content(preview: dict) -> str:
    text = preview["text"]
    if not preview["complete"]:
        text += (f"\n[Showing the first part of {preview['size']} bytes. "
                 f"Fingerprint of the full content: {preview['sha256']}]")
    return text


def render(op: str, summary: dict, preview: dict, requested_by: list[str],
           evidence_copy: str | None = None, beyond: bool = False) -> str:
    asked = "Asked by: " + " > ".join(requested_by)
    if beyond:  # D19-C1
        asked += "\nThis is outside what you gave this agent. Approving allows it once and changes nothing else."
    if op == "mail.send":
        attachments = ", ".join(f"{oid} (version {v})" for oid, v in summary["attachments"])
        lines = ["Approve sending this email?", asked,
                 "To: " + (", ".join(summary["to"]) or "-"),
                 "Cc: " + (", ".join(summary["cc"]) or "-"),
                 "Bcc: " + (", ".join(summary["bcc"]) or "-"),
                 "Subject: " + summary["subject"],
                 "Attachments: " + (attachments or "none")]
        if evidence_copy is not None:  # D26: the gateway's own Bcc, as delivery evidence
            lines.append(f"Evidence: a copy also goes to {evidence_copy}")
        lines += ["", preview["body"]]
    elif op == "dispatch.send":
        lines = ["Approve sending this message?", asked, "To: " + summary["recipient"], "",
                 _content(preview["body"])]
    elif op == "http.send":
        lines = ["Approve this request to a web service?", asked,
                 f"{summary['method']} {summary['url']}"]
        lines += [f"{k}: {v}" for k, v in summary["headers"].items()]
        lines += ["", _content(preview["body"])]
    else:  # obj.write
        v = summary["expect_version"]
        lines = ["Approve this change to a document?", asked,
                 f"Document: {summary['object']} (version {v} becomes {v + 1})", ""]
        if preview.get("diff") is not None:
            lines += ["Changes:", preview["diff"] or "(no change to the text)"]
        else:
            lines += ["New content:", _content(preview["data"])]
    if summary.get("account"):
        lines.insert(3, "Account: " + summary["account"])
    return "\n".join(lines)


def digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def effective_writes(scope: dict) -> list[str]:
    """The documents a requested grant may change, as `Grant.writable` will compute it."""
    if "write" not in scope["ops"]:
        return []
    listed = scope["objects"] if scope["writes"] is None else scope["writes"]
    return sorted(set(listed) - set(scope["pins"]))


def duration(seconds: float) -> str:
    for size, unit in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size and seconds % size == 0:
            n = int(seconds // size)
            return f"{n} {unit}{'' if n == 1 else 's'}"
    return f"{seconds:g} seconds"


def first_access(scope: dict) -> str:
    """What a new agent will ask for first, in plain words (step 66). Nothing binds to it: the request
    itself is shown in full, as `root_request`, when it comes. So anything a plain line doesn't cover
    is shown as it is, never left out."""
    import json
    edits = set(effective_writes(scope))
    plain = {"ops", "objects", "creates", "writes", "recipients", "budget", "expires_in", "accounts"}
    lines = []
    if "read" in scope["ops"]:
        lines.append("Read: " + (", ".join(o for o in scope["objects"]) or "nothing"))
    if "write" in scope["ops"]:
        lines.append("Change: " + (", ".join(sorted(edits)) or "nothing"))
    if scope.get("creates"):
        lines.append(f"Add files: at most {scope['creates']['max']}, only in {scope['creates']['folder']}")
    if "send" in scope["ops"]:
        lines.append(f"Send at most {scope['budget']} emails, only to: " + (", ".join(scope["recipients"]) or "no one"))
    other = [op for op in scope["ops"] if op not in ("read", "write", "send")]
    if other:
        lines.append("Also: " + ", ".join(other))
    if scope["accounts"]:
        lines.append("Using: " + ", ".join(scope["accounts"]))
    lines.append("For: " + duration(scope["expires_in"]))
    lines += [f"{k}: {json.dumps(v, sort_keys=True)}" for k, v in sorted(scope.items()) if k not in plain and v]
    return "\n".join("  " + line for line in lines)


def root_request(request: str, requester: str, person: str, scope: dict, binding: str,
                 raw_writes: bool = False) -> str:
    """Every requested field, represented unambiguously, including empty scope.

    `writes` is shown as the effective set: an omitted write scope means every
    listed object except pinned ones, which a bare `null` would not say.
    """
    import json
    lines = ["Approve a new authority grant?", "Person: " + person,
             "Client: " + requester, "Client identity: " + binding, "Request: " + request,
             "Lifetime from approval: " + str(scope["expires_in"]) + " seconds",
             "Shared external-effect budget: " + str(scope["budget"]),
             "Reads and document writes are scoped below; they do not spend this budget."]
    if person != requester:
        lines.append("Your owner root and this client share one budget and the listed operations.")
    for name in ("ops", "objects", "writes", "pins", "recipients", "max_recipients", "endpoints", "accounts"):
        value = scope[name] if name != "writes" or raw_writes else effective_writes(scope)
        lines.append(name + ": " + json.dumps(value, ensure_ascii=True, sort_keys=True))
    if scope.get("operations"):  # D32-C2: one plain line per typed operation, only when asked for
        from . import operations as typed
        for e in scope["operations"]:
            lines.append("operation: " + typed.DEFINITIONS[e["op"]].display(e["origin"], e["limits"]))
    if scope.get("spend"):
        lines.append("spend: " + ", ".join(f"{amount} {c.upper()} minor units" for c, amount in
                                           sorted(scope["spend"].items())) + " in all, shared with every delegate")
    if scope.get("creates"):  # D32-C5: what the count and the folder mean, only when asked for
        c = scope["creates"]
        lines.append(f"creates: at most {c['max']} new files, only in {c['folder']} and folders inside it")
        lines.append("Each new file is yours, and this grant's ops apply to it. No existing file is replaced.")
    if scope.get("max_reads") is not None:  # only when asked for: earlier displays are unchanged
        lines.append(f"max_reads: {scope['max_reads']} document reads in all, shared with every delegate")
    for entry in scope["recipients"]:
        if entry.startswith("@"):  # D31(4): say plainly what a domain pattern reaches
            lines.append(f"recipients {entry} means anyone at exactly {entry[1:]}, not its subdomains")
    return "\n".join(lines)


def account_change(value: dict) -> str:
    import json
    base = value["base"]
    current = base["credential"] if base else None
    lines = ["Approve this account change?", "Owner: " + value["owner"],
             "Account: " + value["name"], "Action: " + value["action"],
             "Prepared by: " + value["source"], "Request: " + value["request"],
             "Current account revision: " + str(base["revision"] if base else None),
             "Current credential: " + json.dumps(current, sort_keys=True),
             "Current account: " + json.dumps(base["account"] if base else None, ensure_ascii=True, sort_keys=True),
             "Proposed settings: " + json.dumps(value["params"], ensure_ascii=True, sort_keys=True)]
    if value["cipher_sha256"]:
        lines += ["New credential version: " + str((current["version"] if current else 0) + 1),
                  "Encrypted credential commitment: " + value["cipher_sha256"],
                  "Credential text is never displayed. This activates the prepared credential."]
    if value["action"] == "adopt":
        lines.append("Confirm ownership of this existing account. Credential version and revocation stay unchanged.")
    if value["action"] == "revoke":
        lines.append("Stop this account's credential. Held effects and budgets remain held.")
    if value["action"] == "add" and value["params"].get("kind") == "mail":
        lines.append("A matching legacy service mail account is retired. Existing grants are not rewritten.")
    lines.append("No grant is added or widened by this change.")
    return "\n".join(lines)
