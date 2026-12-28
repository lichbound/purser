"""Connecting a new agent with the string the portal shows (D36(5), step 66).

The string holds the invitation (the gateway's address and certificate pin, and a
code that works once, for 10 minutes), who made it, and the first access they
picked. `connect` makes the agent's own key, enrolls it, saves the identity, and
asks for that access. The person then signs the request in the portal: the string
itself grants nothing.

It can be stopped, or lose a reply, at any point and be run again with the same
string. The key is on disk before the code is sent, and the gateway gives the same
key the same answer while the invitation lasts.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
from pathlib import Path

from . import wire
from .client import GONE, Client, Denied, Identity, Malformed, PurserError, enroll, new_key

PREFIX = "purser1."
LIMIT = 16_000
NAME = re.compile(r"[A-Za-z0-9_-]{1,64}")

# Vulnerable controls, for tests only: each removes one protection.
VULNERABILITIES = frozenset({
    "connect_key_unsaved",  # the key isn't kept before the code is sent: a lost reply strands the agent
})


def parse(text: str) -> dict:
    """The invitation in a connection string, or ValueError. Line breaks a terminal or a mail
    program put in it are ignored."""
    text = "".join(text.split())
    if not text.startswith(PREFIX) or len(text) > LIMIT:
        raise ValueError(f"not a connection string: one starts with {PREFIX} and is shown by the portal")
    body = text[len(PREFIX):]
    try:
        value = json.loads(base64.b64decode(body + "=" * (-len(body) % 4), altchars=b"-_", validate=True))
    except (binascii.Error, ValueError):
        raise ValueError("the connection string is damaged or cut short; copy all of it") from None
    fields = ("invite", "peer", "person", "code", "address", "certificate_sha256")
    if not isinstance(value, dict) or not all(isinstance(value.get(k), str) and value[k] for k in fields):
        raise ValueError("the connection string is incomplete")
    if not NAME.fullmatch(value["peer"]):  # it names a file here
        raise ValueError("the connection string has no valid agent name")
    if not isinstance(value.get("access", {}), dict):
        raise ValueError("the connection string's access is malformed")
    wire.normalize_fingerprint(value["certificate_sha256"])
    return value


def _save_new(path: Path, value: dict) -> None:
    """Owner-only from its first byte, whole or not at all, and never over an existing file."""
    temporary = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(value, f)
            f.flush()
            os.fsync(f.fileno())
        os.link(temporary, path)
    finally:
        os.unlink(temporary)


def _key(path: Path, code: str) -> bytes:
    """This attempt's key: the one saved by an earlier try with the same code, or a new one, saved first."""
    code_sha256 = hashlib.sha256(code.encode()).hexdigest()
    if path.exists():
        if path.stat().st_mode & 0o077:
            raise ValueError(f"{path} must be readable only by its owner (chmod 600)")
        saved = json.loads(path.read_text())
        if saved["code_sha256"] == code_sha256:
            return base64.b64decode(saved["session_key"])
        path.unlink()  # an earlier string's key, never enrolled here: `state` would exist
    key = new_key()
    _save_new(path, {"code_sha256": code_sha256, "session_key": base64.b64encode(key).decode()})
    return key


def _enrolled(identity: Identity, **how) -> bool:
    """Whether the gateway still knows this identity's key."""
    with Client.remote(identity, **how) as client:
        try:
            client.call("hello")
        except PurserError as exc:
            if exc.reason in GONE:
                return False
            raise
    return True


def _set_aside(state: Path, identity: Identity) -> None:
    """Move a removed agent's identity and task states out of its name's way. Nothing is deleted, and
    a program still using them is never moved out from under: it would write over the new agent's."""
    aside = f"{state.name}.removed-{hashlib.sha256(identity.key).hexdigest()[:12]}"
    files = [p for p in state.parent.iterdir() if p.name.startswith(state.name + ".access-")]
    locks = []
    try:
        for path in files:
            if path.name.endswith(".lock"):
                import fcntl
                locks.append(os.open(path, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)))
                try:
                    fcntl.flock(locks[-1], fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError:
                    raise ValueError(f"a program is still running as the removed agent {identity.peer}; close it "
                                     "(Claude Code, for example), then run this again with the same string") from None
        for path in files:
            os.rename(path, state.with_name(aside + path.name[len(state.name):]))
        os.rename(state, state.with_name(aside))  # last: until then, a repeat finishes the move
    finally:
        for fd in locks:
            os.close(fd)


def connect(text: str, state: Path, *, timeout: float = 30.0, connector=None,
            vulnerabilities=()) -> tuple[Identity, dict | None]:
    """Enroll with a connection string and ask for its first access. Returns the identity saved at
    `state` and the access request (None when no access was picked)."""
    unknown = set(vulnerabilities) - VULNERABILITIES
    if unknown:
        raise ValueError(f"unknown vulnerabilities: {sorted(unknown)}")
    given = parse(text)
    pin = wire.normalize_fingerprint(given["certificate_sha256"])
    first = None
    if given.get("access"):
        first = {"person": given["person"], "scope": given["access"], "idem": f"first-access-{given['invite']}"}
    waiting = state.with_name(state.name + ".enrolling")
    if state.exists():  # an earlier run enrolled; anything else there is never overwritten
        identity = Identity.load(state)
        if (identity.peer, identity.fingerprint) != (given["peer"], pin):
            raise ValueError(f"{state} already holds another identity, of another name or gateway. Use another name in "
                             "the portal, or another file with --state")
        ours = identity.first_access == first
        if _enrolled(identity, timeout=timeout, connector=connector):
            if not ours:
                raise ValueError(f"{state} already holds another identity, and it is still connected")
        elif ours and first:  # the pick names its invitation
            raise ValueError("this string's agent was removed from Purser; make a new string in the portal")
        else:  # an earlier agent of this name, removed since
            _set_aside(state, identity)
    if not state.exists():
        key = new_key() if "connect_key_unsaved" in vulnerabilities else _key(waiting, given["code"])
        try:
            identity = enroll(given["address"], code=given["code"], fingerprint=pin, key=key, timeout=timeout,
                              connector=connector)
        except (Denied, Malformed):  # for good: this key will never be enrolled
            waiting.unlink(missing_ok=True)
            raise
        if identity.peer != given["peer"]:
            raise ValueError("the gateway enrolled another agent than the string names")
        identity.first_access = first
        whole = state.with_name(state.name + ".new")
        identity.save(whole)
        os.replace(whole, state)
    waiting.unlink(missing_ok=True)
    if first is None:
        return identity, None
    with Client.remote(identity, timeout=timeout, connector=connector) as client:
        return identity, client.request_root(first["person"], first["scope"], idem=first["idem"])
