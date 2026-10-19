"""Local worker launcher and a key-free, framed process proxy."""

from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import secrets

from .confine import spawn, require_confinement

from .client import Features, Operations, PurserError, ReplyLost, receive, transmit
from .recovery import Commands, RecoveryRequired
from .workflow import STEPS, grant_seconds
from .timing import REPLY_SECONDS, COORDINATOR_MARGIN, Timing

VULNERABILITIES = frozenset({"pipe_correlation"})


class WorkerProxy(Operations):
    process_worker = True

    def __init__(self, process, pipe, peer, *, vulnerabilities=()):
        if set(vulnerabilities) - VULNERABILITIES:
            raise ValueError("unknown transport vulnerable control")
        self.process, self.pipe, self.peer = process, pipe, peer
        self.features = Features()
        self.timing = Timing()
        self.reply_wait = REPLY_SECONDS
        self.serial, self.lock, self.vulnerabilities = 0, threading.Lock(), set(vulnerabilities)
        self.assignment, self.command = None, None
        self.connection_id = secrets.token_hex(12)

    def bind(self, assignment):
        self.assignment = assignment

    def set_command(self, command):
        self.command = command

    def assign(self, handle=None, **assignment):
        self.bind(assignment)
        return self.call("assign", None, assignment)

    def call(self, op, handle, args):
        with self.lock:
            return self._call(op, handle, args)

    def _call(self, op, handle, args):
        try:
            calls = ((self.assignment or {}).get("model") or {}).get("calls", 0) if op == "compute" else 0
            self.reply_wait = self.timing.worker_wait(calls)
            if op in self.timing.bounds:
                self.reply_wait = max(self.reply_wait, self.timing.effect_wait(op) + COORDINATOR_MARGIN)
            self.serial += 1
            rid = str(self.serial)
            command, self.command = self.command or f"{self.connection_id}:{rid}", None
            context = ({n: self.assignment[n] for n in ("run", "role", "generation")}
                       if self.assignment else None)
            self.send({"id": rid, "command": command, "context": context,
                       "op": op, "handle": handle, "args": args})
            reply = self.receive()
            if "pipe_correlation" not in self.vulnerabilities and reply.get("re") != rid:
                raise ValueError("mismatched worker reply")
            if "error" in reply:
                raise PurserError(**reply["error"])
            if "lost" in reply:
                raise ReplyLost("worker lost a gateway reply")
            if "paused" in reply:
                raise RecoveryRequired(reply["paused"], retryable=reply.get("retryable", False))
            return reply["result"]
        except (OSError, ValueError, KeyError) as exc:
            if self.pipe:
                self.pipe.close()  # Never consume a delayed reply as another command's result.
            raise ReplyLost("worker pipe reply lost") from exc

    def send(self, request):
        self.pipe.settimeout(self.reply_wait)
        transmit(self.pipe, request)

    def receive(self):
        return receive(self.pipe)

    def compute(self, handle, **args):
        return self.call("compute", handle, args)

    def close(self):
        self.pipe.close()
        try:
            try:
                self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                # Only the child created by this proxy. Never another application.
                self.process.terminate()
                self.process.wait(timeout=3)
        finally:
            if getattr(self, "dialer", None):
                self.dialer.close()


def start_worker(state_directory, address, pin, peer, code=None, *, effect_seconds=None, unconfined=False):
    parent, child = socket.socketpair()
    # A reply can be minutes away: an agent's compute is several model turns. (See channel.py.)
    parent.settimeout(REPLY_SECONDS)
    config = {"address": address, "pin": pin, "peer": peer, "code": code, "effect_seconds": effect_seconds}
    env = {"BOSUN_BOOTSTRAP": json.dumps(config)}
    try:
        process, dialer = spawn([sys.executable, "-m", "bosun.worker", "--fd", str(child.fileno()),
            "--state", str(state_directory) if unconfined else "/state"],
            state_directory, address, child.fileno(), env=env, unconfined=unconfined)
    except BaseException:
        parent.close()
        raise
    finally:
        child.close()
    proxy = WorkerProxy(process, parent, peer)
    proxy.dialer = dialer
    proxy.configured_effect_seconds = effect_seconds
    try:
        ready = receive(parent)
        if ready != {"ready": peer}:
            raise RecoveryRequired("worker could not establish its existing identity")
        proxy.negotiate()
        return proxy
    except BaseException:
        proxy.close()
        raise


def launch_workers(ledger, coordinator, run, parent, worker_directory, roles=STEPS, *, unconfined=False):
    """Resume the same four identities; no worker key is loaded by this process.

    Worker state must be outside the coordinator's runtime tree. Codes travel
    only through the child's bootstrap environment, never its command line.
    """
    coordinator.negotiate()
    worker_directory = Path(worker_directory).resolve()
    runtime = ledger.path.resolve().parent
    if worker_directory == runtime or worker_directory.is_relative_to(runtime):
        raise ValueError("worker state must be outside the coordinator runtime directory")
    if not unconfined:
        require_confinement()  # Fail before issuing invitations if bubblewrap is missing.
    commands = Commands(ledger, {coordinator.peer: coordinator})
    workers = {}
    try:
        for role in roles:
            if role not in STEPS:
                raise ValueError("unknown worker role")
            peer = f"{run}_{role}"
            cid = f"{run}:{role}:0:invite"
            row = ledger.one("SELECT request FROM outbox WHERE id=?", (cid,))
            if row:
                args = json.loads(row["request"])["args"]
            else:
                remaining = coordinator.describe(parent)["expires_in"]
                # Invitation authenticates the worker but grants no data/effect authority.
                args = {"name": peer, "ops": [], "objects": [], "expires_in": grant_seconds(remaining)}
            invitation = commands.execute(cid, run, coordinator.peer, "invite", parent, args)
            if invitation["certificate_sha256"] != coordinator.fingerprint:
                raise RecoveryRequired("invitation pin differs from the authenticated gateway")
            state = worker_directory / role
            if state.resolve().is_relative_to(runtime):
                raise ValueError("worker state resolves inside coordinator runtime directory")
            # Existing worker state is interpreted only by the worker itself.
            code = invitation["code"]
            if code is None and not state.exists():
                if not coordinator.features.invite_reissue:
                    raise RecoveryRequired("lost invitation code requires gateway reissue")
                # Reissue is safe to repeat only here, before any child is launched.
                # Its result is intentionally not cached as an indefinitely usable code.
                invitation = coordinator.invite_reissue(parent, invitation["invite"])
                code = invitation["code"]
            workers[role] = start_worker(state, coordinator.address, coordinator.fingerprint, peer, code,
                                        effect_seconds=coordinator.configured_effect_seconds, unconfined=unconfined)
        return workers
    except BaseException:
        for worker in workers.values():
            worker.close()
        raise
