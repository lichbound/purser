"""Changing a person's envelope on a running service (W12(a), D35-C7, step 61).

    purser-admin envelope show [PERSON]
    purser-admin envelope change PERSON [--add-endpoint E ...] [--remove-endpoint E ...]
                                        [--add-recipient R ...] [--remove-recipient R ...]

A person's envelope (D31(4), step 42) bounds the recipients and endpoints their signed
roots may name. It lives in `service.json`, which the service reads at start. Until this
step, changing one (moving the analysts to another Gemini model, say) meant a hand edit and
a restart. `envelope change` makes it one operator command on the running service:

1. **Checked like the file.** The new envelope goes through the same rules as `service.json`
   at start (`root_requests.limits`): canonical spellings, endpoints that parse, and no
   shared public provider as a recipient pattern. It refuses an unknown person, adding what
   is already there, removing what isn't, and a change that changes nothing.
2. **Never over a hand edit.** If the `root_request_caps` in `service.json` no longer match
   what the service loaded, someone edited the file since the start: the command refuses and
   changes nothing, rather than make that edit live unchecked or silently write over it.
3. **Saved, then live.** `service.json` is rewritten atomically (a temporary file, fsync,
   rename, mode 600), the previous file kept as `service.json.prev`; only then does the
   running service take the new envelope, under the broker lock, with a journal entry. If
   the file can't be written, nothing changes.

What it changes, and what it doesn't:

- **Narrowing bites at the next use.** Every use of an envelope-bound root is rechecked
  against the person's current envelope (D31-C1): admission, commit, the final check before
  handoff, approval coverage and reconciliation. A removed endpoint is refused there as
  `out_of_scope`; an uncertain effect keeps its reservation and stays uncertain.
- **Widening grants nothing.** A root's own bounds are what the person signed. A new
  endpoint can be used only once a new signed request names it and the person approves it,
  so a model change still ends in the person's approval of the renewal (D35-C7).
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from . import http_tool, mail
from .remote import PEER_NAME
from .root_requests import envelopes as root_envelopes
from .root_requests import limits as root_limits

VULNERABILITIES = frozenset({
    "envelope_change_unsaved",  # the running service takes the change, service.json doesn't: a restart undoes it
    "envelope_change_not_live",  # service.json takes the change, the running service doesn't until a restart
    "envelope_change_unchecked",  # the new envelope skips the rules service.json is held to at start
    "envelope_change_over_hand_edits",  # a hand edit made since the start is written over without a word
})
FIELDS = ("recipients", "endpoints")


class EnvelopeError(ValueError):
    pass


def show(caps, person=None) -> dict:
    envelopes = (caps or {}).get("envelopes") or {}
    if person is None:
        return {"signed_requests": caps is not None, "envelopes": envelopes}
    return {"person": person, "envelope": envelopes.get(person)}


def _strings(value, what) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > 100 or any(not isinstance(x, str) for x in value):
        raise EnvelopeError(f"{what}: a list of strings")
    return value


def _key(field, entry):
    """How two spellings of one entry compare: canonical recipients, parsed endpoints."""
    try:
        if field == "recipients":
            return mail.normalize_entry(entry)
        return http_tool.parse_endpoint(entry)
    except (mail.MailError, http_tool.HttpError):
        raise EnvelopeError(f"not a valid {field[:-1]}: {entry!r}") from None


def changed(envelope: dict | None, add: dict, remove: dict, vulns=()) -> tuple[dict, dict]:
    """The person's new envelope (as raw lists) and what changed, or EnvelopeError."""
    current = {"recipients": [], "endpoints": [], "public_domains": []}
    current.update({k: list(v) for k, v in (envelope or {}).items()})
    added, removed = {}, {}
    for field in FIELDS:
        adds, removes = _strings(add.get(field), f"add {field}"), _strings(remove.get(field), f"remove {field}")
        if "envelope_change_unchecked" in vulns:
            current[field] = [e for e in current[field] if e not in removes] + adds
            added[field], removed[field] = adds, removes
            continue
        keys = {_key(field, e): e for e in current[field]}
        add_keys = [_key(field, e) for e in adds]
        remove_keys = [_key(field, e) for e in removes]
        if len(set(add_keys)) != len(add_keys) or len(set(remove_keys)) != len(remove_keys):
            raise EnvelopeError(f"{field}: the same entry is named twice")
        if set(add_keys) & set(remove_keys):
            raise EnvelopeError(f"{field}: an entry is both added and removed")
        there = [e for e, k in zip(adds, add_keys) if k in keys]
        if there:
            raise EnvelopeError(f"{field}: already in the envelope: {there[0]}")
        missing = [e for e, k in zip(removes, remove_keys) if k not in keys]
        if missing:
            raise EnvelopeError(f"{field}: not in the envelope: {missing[0]}")
        current[field] = [e for k, e in keys.items() if k not in set(remove_keys)] + adds
        if adds:
            added[field] = adds
        if removes:
            removed[field] = [keys[k] for k in remove_keys]
    if not any(added.values()) and not any(removed.values()):
        raise EnvelopeError("nothing to change: name an entry to add or remove")
    return current, {"added": added, "removed": removed}


def new_caps(raw_caps: dict, person: str, envelope: dict, vulns=()) -> dict:
    """The whole caps with this person's envelope replaced, checked as service.json is at start."""
    caps = json.loads(json.dumps(raw_caps))
    caps.setdefault("envelopes", {})[person] = envelope
    if "envelope_change_unchecked" in vulns:
        return caps
    try:
        return root_limits(caps, vulns)
    except ValueError as exc:
        raise EnvelopeError(str(exc)) from None


def read_config(path: Path) -> dict:
    given = json.loads(path.read_text())
    if not isinstance(given, dict):
        raise EnvelopeError(f"{path} is not a JSON object")
    return given


def save(path: Path, config: dict) -> Path:
    """Atomically replace service.json, keeping the file it replaces as service.json.prev."""
    previous = path.with_name(path.name + ".prev")
    _write(previous, path.read_bytes())
    _write(path, (json.dumps(config, indent=1) + "\n").encode())
    return previous


def _write(path: Path, data: bytes) -> None:
    temporary = path.with_name(path.name + ".tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temporary, path)
    directory = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def first(service, person: str, recipients) -> dict:
    """A new person's envelope, set as `person add` makes their link (D36(4), step 66): the addresses
    their agents may email, and no endpoints. Someone who has an envelope keeps it: the same one again
    is a repeat of the command, and another is `envelope change`'s to make."""
    wanted = {"recipients": _strings(recipients, "recipients"), "endpoints": [], "public_domains": []}

    def build(current):
        if current is None:
            return wanted, {"added": {"recipients": wanted["recipients"]}, "removed": {}}
        if root_envelopes({person: current}) == root_envelopes({person: wanted}):
            return None
        raise EnvelopeError(f"{person} already has an envelope; change it with `purser-admin envelope change`")
    return _apply(service, person, build, new=True)


def change(service, args: dict) -> dict:
    """The `envelope.change` operator operation, inside the running service."""
    person = args.get("person")
    if not isinstance(person, str) or not PEER_NAME.fullmatch(person):
        raise EnvelopeError("person: a person's name")
    add = args.get("add") or {}
    remove = args.get("remove") or {}
    if not isinstance(add, dict) or not isinstance(remove, dict) or set(add) - set(FIELDS) or set(remove) - set(FIELDS):
        raise EnvelopeError(f"add and remove name {' and '.join(FIELDS)}")
    return _apply(service, person, lambda current: changed(current, add, remove, service.vulns))


def _apply(service, person: str, build, new: bool = False) -> dict:
    """Save and then make live what `build` returns for the person's current envelope (None: as it is)."""
    vulns = service.vulns
    b = service.server.broker
    path = service.state / "service.json"
    with service.envelope_lock:  # one change at a time: the file and the service move together
        live = b.root_requests.caps
        if live is None:
            raise EnvelopeError("this service has no root_request_caps: envelopes bound person-signed roots, "
                                "which need them (purser-admin init writes them)")
        given = read_config(path)
        on_disk = given.get("root_request_caps")
        if "envelope_change_over_hand_edits" in vulns:
            on_disk = live
        else:
            try:
                same = root_limits(on_disk) == live
            except ValueError:
                same = False
            if not same:
                raise EnvelopeError("service.json was edited since the service started; nothing was changed. "
                                    "Restart the service and run `purser-admin check`, then change the envelope")
        with b.lock:
            known = person in (live.get("envelopes") or {}) or b.db.execute(
                "SELECT 1 FROM persons WHERE peer = ?", (person,)).fetchone() is not None
        if not known and not new:
            raise EnvelopeError(f"{person} is neither enrolled nor in an envelope")
        built = build((on_disk.get("envelopes") or {}).get(person))
        if built is None:
            return {"person": person, "envelope": live["envelopes"][person]}
        envelope, delta = built
        caps = new_caps(on_disk, person, envelope, vulns)
        previous = None
        if "envelope_change_unsaved" not in vulns:
            previous = save(path, {**given, "root_request_caps": caps})
        with b.lock:
            if "envelope_change_not_live" not in vulns:
                b.root_requests.caps = caps
                service.settings["root_request_caps"] = caps
            b.journal.record("operator", action="envelope.change", person=person, **delta)
    return {"person": person, "envelope": caps["envelopes"][person], **delta,
            "saved": str(path), "previous": str(previous) if previous else None}
