"""The two network listeners, each in a sandbox of its own (D33-C6, D33-C7, step 65).

Bytes from the network are first handled by a process that holds no authority: the
portal's web server (`portal_web.py`) and the agents' listener (`agent_front.py`). This
module is the gateway's side of both. The service opens each port itself, then starts the
sandbox with that listening socket and one channel. The sandbox (Bubblewrap,
`sandbox.py`) has no network of its own, so it can answer connections and never make
one, and it sees none of the gateway's files, its operator socket or its other processes.

**What comes back over a channel is treated as hostile.** Only the messages described in
each module are taken, checked field by field. Anything else ends that sandbox, and a new
one is started.

**There is no other way to run them.** A sandbox that can't start leaves its listener
unanswered, `purser-admin check` fails with the reason, and the rest of the gateway runs.
Starting is tried again after a second, then at longer waits up to 30. The port stays
open meanwhile, so nothing else can take it.
"""

from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

from .in_sandbox import CHANNEL_ENV, LISTEN_ENV, confinement
from .portal_web import BODY_LIMIT, GET_VIEWS, ITEM_LIMIT, MAX_CONNECTIONS, POSTS, TOKEN_LIMIT
from .sandbox import spawn_confined
from .wire import FrameError, encode_frame, recv_frame, send_frame

PACKAGE = Path(__file__).resolve().parent
FIRST_WAIT, LONGEST_WAIT = 1.0, 30.0  # before starting a sandbox again
STEADY = 60.0  # one that ran this long starts the waits over
READY_SECONDS = 15.0
RENEWAL_LOOK = 1.0  # how often the portal's certificate files are looked at
ROOT = {"app", "bin", "dev", "lib", "lib64", "proc", "tmp", "usr"}  # all a sandbox has
START = "import sys; sys.path.insert(0, {0!r}); import {1} as front; front.main()"

# Vulnerable controls, for tests only: each removes one protection.
VULNERABILITIES = frozenset({
    "front_unconfined",  # both listeners run outside a sandbox, as the gateway's user
    "front_host_network",  # the sandboxes keep the machine's network
    "front_falls_back",  # a sandbox that can't start is replaced by an unconfined process
    "portal_channel_any_op",  # the portal's channel takes any operation, the operator's included
    "agent_front_names_peer",  # the agents' listener may say who a connection is, and needs no proof
})


class Hostile(Exception):
    """A message no honest front sends."""


def python() -> str:
    """The interpreter by a path that exists in the sandbox, which has only /usr."""
    for candidate in (sys.executable, "/usr/bin/python3"):
        path = Path(candidate or "/").resolve()
        if path.is_relative_to("/usr") and path.is_file():
            return str(path)
    raise RuntimeError("no Python under /usr to run in the sandbox")


class _Reason:
    """The end of what a front wrote to stderr: why it couldn't start, for `check`."""

    def __init__(self):
        self.read_fd, self.write_fd = os.pipe()
        self.tail = b""
        self.thread = threading.Thread(target=self._drain, daemon=True)
        self.thread.start()

    def _drain(self) -> None:
        with os.fdopen(self.read_fd, "rb", buffering=0) as f:
            while chunk := f.read(4096):
                self.tail = (self.tail + chunk)[-300:]

    def text(self) -> str:
        self.thread.join(1)
        lines = self.tail.decode(errors="replace").strip().splitlines()
        return "".join(c for c in lines[-1] if c.isprintable()) if lines else ""


class Front:
    """One listener's sandbox, kept running. Subclasses say what is sent to it and what it may send."""

    name = ""
    module = ""  # what runs in the sandbox, and the files it needs
    files: tuple[str, ...] = ()

    def __init__(self, listener: socket.socket, vulns=()):
        self.listener, self.vulns = listener, frozenset(vulns)
        self.running = False
        self.reason: str | None = "starting"
        self.restarts = 0
        self._refused, self._refused_before = 0, 0
        self._stopping = threading.Event()
        self._tried = threading.Event()  # the first start has succeeded or failed
        self._lock = threading.Lock()
        self._channel: socket.socket | None = None
        self._send_lock = threading.Lock()
        self._thread: threading.Thread | None = None

    @property
    def refused_sources(self) -> int:
        return self._refused_before + self._refused

    def status(self) -> dict:
        return {"running": self.running, "restarts": self.restarts, "reason": self.reason}

    def start(self) -> "Front":
        # The sandbox dies with the thread that started it, so one thread keeps it for good.
        self._thread = threading.Thread(target=self._keep_running, daemon=True)
        self._thread.start()
        return self

    def wait_tried(self, seconds: float) -> bool:
        """Until the first start has succeeded or failed."""
        return self._tried.wait(seconds)

    def stop(self) -> None:
        with self._lock:
            self._stopping.set()
            if self._channel is not None:
                _shut(self._channel)
        if self._thread is not None:
            self._thread.join(10)
        self.listener.close()

    # ---- what a subclass provides ----

    def _setup(self) -> dict:
        raise NotImplementedError

    def _began(self, channel: socket.socket) -> None:
        """The front is running. Called before its first message is read."""

    def _message(self, channel: socket.socket, msg: dict) -> None:
        raise NotImplementedError

    # ---- keeping it running ----

    def _keep_running(self) -> None:
        wait, confined = FIRST_WAIT, "front_unconfined" not in self.vulns
        while not self._stopping.is_set():
            began = time.monotonic()
            try:
                reason = self._run_once(confined)
            except Exception as exc:  # noqa: BLE001  (bwrap missing, a certificate gone: reported, tried again)
                reason = f"{type(exc).__name__}: {exc}"[:300]
            started, self.running, self.reason = self.running, False, reason
            self._refused_before, self._refused = self.refused_sources, 0
            self._tried.set()
            if not self._stopping.is_set():
                print(f"purser service: the {self.name} listener is off, starting it again: {reason}",
                      file=sys.stderr, flush=True)
            if not started and "front_falls_back" in self.vulns:
                confined = False
            if time.monotonic() - began > STEADY:
                wait = FIRST_WAIT
            if self._stopping.wait(wait):
                return
            wait = min(wait * 2, LONGEST_WAIT)
            self.restarts += 1

    def _spawn(self, confined: bool, stderr: int) -> tuple[subprocess.Popen, socket.socket]:
        inherit = {LISTEN_ENV: self.listener}
        if confined:
            binds = [(PACKAGE / name, f"/app/purser/{name}") for name in ("__init__.py", "in_sandbox.py", "wire.py",
                                                                          "networks.py", *self.files)]
            command = [python(), "-I", "-c", START.format("/app", self.module)]
            options = ("--share-net",) if "front_host_network" in self.vulns else ()
            proc, ours = spawn_confined(command, binds, (CHANNEL_ENV,), stderr, inherit=inherit, options=options)
            return proc, ours[CHANNEL_ENV]
        ours, theirs = socket.socketpair()
        with theirs:
            fds = {CHANNEL_ENV: theirs.fileno(), LISTEN_ENV: self.listener.fileno()}
            proc = subprocess.Popen([python(), "-I", "-c", START.format(str(PACKAGE.parent), self.module)],
                                    pass_fds=tuple(fds.values()), env={k: str(v) for k, v in fds.items()},
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=stderr)
        return proc, ours

    def _run_once(self, confined: bool) -> str:
        """Run one sandbox until it ends. Returns why it did."""
        said = _Reason()
        try:
            proc, channel = self._spawn(confined, said.write_fd)
        finally:
            os.close(said.write_fd)
        ended = None
        try:
            with self._lock:
                if self._stopping.is_set():
                    return "stopped"
                self._channel = channel
            channel.settimeout(READY_SECONDS)
            self.send(channel, self._setup())
            ready = recv_frame(channel)
            if confined:
                self._check_confined(ready)
            channel.settimeout(None)
            self.running, self.reason = True, None
            self._began(channel)
            self._tried.set()
            while True:
                self._message(channel, recv_frame(channel))
        except (Hostile, FrameError, RecursionError) as exc:
            ended = f"stopped: it sent something the gateway doesn't take ({exc})"
        except (OSError, EOFError):
            pass  # it ended, or the service is stopping
        finally:
            with self._lock:
                self._channel = None
            code = _end(proc, channel, at_once=ended is not None or self._stopping.is_set())
        if ended is None:
            ended = f"it ended (exit {code})" + (f": {text}" if (text := said.text()) else "")
        return ended

    def _check_confined(self, msg: dict) -> None:
        """Before any connection reaches it, the front says what it is confined to.

        It is still the gateway's own code then, so this catches a Bubblewrap or a kernel
        that didn't do what was asked, not a front someone has taken over.
        """
        ready = msg.get("ready")
        if set(msg) != {"ready"} or not isinstance(ready, dict) or set(ready) != {"namespaces", "root"}:
            raise Hostile("no ready message")
        mine, theirs = confinement()["namespaces"], ready["namespaces"]
        shared = [kind for kind in mine if not theirs.get(kind) or theirs[kind] == mine[kind]]
        if "front_host_network" in self.vulns:
            shared = [kind for kind in shared if kind != "net"]
        if shared or not set(ready["root"]) <= ROOT:
            raise Hostile(f"its sandbox isn't closed: {', '.join(shared) or 'extra files'}")

    def send(self, channel: socket.socket, msg: dict) -> None:
        with self._send_lock:
            send_frame(channel, msg)

    def _count_refused(self, msg: dict) -> None:
        n = msg["refused_sources"]
        if type(n) is not int or not self._refused < n < 1 << 53:
            raise Hostile("refused_sources")
        self._refused = n


def _shut(sock: socket.socket) -> None:
    try:
        sock.shutdown(socket.SHUT_RDWR)  # wakes a thread waiting on it, which closing doesn't
    except OSError:
        pass


def _end(proc: subprocess.Popen, channel: socket.socket, at_once: bool) -> int:
    """End a front and everything in its sandbox. Returns its exit code."""
    _shut(channel)
    if not at_once:
        try:
            proc.wait(1)
        except subprocess.TimeoutExpired:
            pass
    if proc.poll() is None:
        # The sandbox's first process as well as bwrap itself: under load it can miss the
        # signal its parent's death sends, and it must not go on holding the port.
        try:
            children = Path(f"/proc/{proc.pid}/task/{proc.pid}/children").read_text().split()
        except OSError:
            children = []
        for pid in (*map(int, children), proc.pid):
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        proc.wait()
    channel.close()
    return proc.returncode


class PortalFront(Front):
    """The portal's web server. Every request is carried out by `Portal.answer`, which trusts none of it."""

    name = "portal"
    module = "purser.portal_web"
    files = ("portal_web.py", "portal_assets")

    def __init__(self, portal, listener: socket.socket, networks, vulns=(), operate=None):
        super().__init__(listener, vulns)
        self.portal, self.networks = portal, networks
        self.operate = operate if "portal_channel_any_op" in self.vulns else None
        self.named = {"person"} if self.vulns & {"portal_no_session", "portal_other_persons_view"} else set()
        self._last = 0
        self._sent = None
        self._progress = threading.BoundedSemaphore(MAX_CONNECTIONS)

    def start(self) -> "PortalFront":
        super().start()
        threading.Thread(target=self._watch_certificate, daemon=True).start()
        return self

    def _setup(self) -> dict:
        self._last = 0
        self._progress = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self._sent, cert, key = self.portal.certificate()
        return {"cert": cert, "key": key, "networks": self.networks, "host": self.portal.config["host"],
                "origin": self.portal.config["origin"], "switches": sorted(self.vulns)}

    def _watch_certificate(self) -> None:
        """Hand a renewed certificate on, without a restart."""
        while not self._stopping.wait(RENEWAL_LOOK):
            stamp, cert, key = self.portal.certificate()
            with self._lock:
                channel = self._channel if self.running and stamp != self._sent else None
            if channel is not None:
                try:
                    self.send(channel, {"cert": cert, "key": key})
                    self._sent = stamp
                except OSError:
                    pass  # it just ended; the next one starts with this certificate

    def _message(self, channel: socket.socket, msg: dict) -> None:
        if set(msg) == {"refused_sources"}:
            return self._count_refused(msg)
        if not {"id", "op", "token", "item", "body"} <= set(msg) <= {"id", "op", "token", "item", "body"} | self.named:
            raise Hostile("fields")
        rid, op = msg["id"], msg["op"]
        if type(rid) is not int or not self._last < rid < 1 << 53:
            raise Hostile("id")
        if not all(isinstance(msg[k], str) for k in ("op", "token", "item", "body")):
            raise Hostile("types")
        if op not in GET_VIEWS | POSTS and self.operate is None:
            raise Hostile("op")
        if (len(msg["token"]) > TOKEN_LIMIT or len(msg["item"]) > ITEM_LIMIT
                or len(msg["body"].encode(errors="surrogatepass")) > BODY_LIMIT):
            raise Hostile("size")
        self._last = rid
        progress = self._progress
        # It has no more connections than this, so it can't be waiting for more answers. The moment
        # allowed is for an answer it has read whose thread here hasn't finished.
        if not progress.acquire(timeout=5):
            raise Hostile("too many at once")
        threading.Thread(target=self._answer, args=(channel, progress, msg), daemon=True).start()

    def _answer(self, channel: socket.socket, progress, msg: dict) -> None:
        try:
            if msg["op"] not in GET_VIEWS | POSTS:
                status, body = 200, self.operate(msg["op"], json.loads(msg["body"] or "{}"))
            else:
                status, body = self.portal.answer(msg["op"], msg["token"], msg["item"], msg["body"], msg.get("person"))
        except Exception:  # noqa: BLE001  (one request's failure is that request's)
            status, body = 500, {"error": "failed"}
        try:
            try:
                self.send(channel, {"id": msg["id"], "status": status, "body": body})
            except FrameError:  # larger than a frame
                self.send(channel, {"id": msg["id"], "status": 500, "body": {"error": "too_large"}})
        except OSError:
            pass  # the front ended meanwhile
        finally:
            progress.release()


class AgentFront(Front):
    """The agents' listener. `connect` is the broker's: a new remote connection's other end."""

    name = "agents"
    module = "purser.agent_front"
    files = ("agent_front.py",)

    def __init__(self, listener: socket.socket, cert: str, key: str, networks, connect, vulns=()):
        super().__init__(listener, vulns)
        self.cert, self.key, self.networks, self.connect = cert, key, networks, connect

    def _setup(self) -> dict:
        return {"cert": self.cert, "key": self.key, "networks": self.networks}

    def _message(self, channel: socket.socket, msg: dict) -> None:
        if set(msg) == {"refused_sources"}:
            return self._count_refused(msg)
        peer = msg.pop("peer", None) if "agent_front_names_peer" in self.vulns else None
        if msg != {"open": True} or msg["open"] is not True:
            raise Hostile("fields")
        theirs = self.connect(peer)
        if theirs is None:
            return self.send(channel, {"open": False})
        with theirs, self._send_lock:
            frame = encode_frame({"open": True})
            if socket.send_fds(channel, [frame], [theirs.fileno()]) != len(frame):
                raise OSError("the channel is full")
