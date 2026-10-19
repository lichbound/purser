"""A small web service for testing the HTTP tool, and its record of what arrived.

`log` is every request that reached it, in order, with all its headers, so
a test can check what the gateway really sent (the credential included)
and what it didn't. It honors Idempotency-Key: a repeated key gets the
first response again and is logged as a replay, not a new effect, even when
it arrives while the first is still being answered (it waits for that answer).

Paths with special behavior:
    /echo-auth/...  answers with the Authorization header it received
    /redirect/...   answers 302 to `redirect_to`
    /slow/...       waits `slow_seconds` before answering
    /trickle/...    sends its 20-byte body one byte every `trickle_seconds`
    /status/NNN     answers with HTTP status NNN
"""

from __future__ import annotations

import http.server
import json
import threading
import time


class Service:
    def __init__(self, redirect_to: str = "", slow_seconds: float = 2.0):
        self.log: list[dict] = []
        self.redirect_to = redirect_to
        self.slow_seconds = slow_seconds
        self.trickle_seconds = 0.2
        self._answers: dict[str, tuple[int, dict, bytes]] = {}
        self._pending: dict[str, threading.Event] = {}  # keys whose first request is in progress
        self._lock = threading.Lock()
        service = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _handle(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                key = self.headers.get("Idempotency-Key")
                entry = {"method": self.command, "path": self.path, "body": body,
                         "headers": {k.lower(): v for k, v in self.headers.items()},
                         "idem": key}
                # A key already in progress is the same request again, as a real
                # service treats it: wait for the first one's answer and replay it.
                waiting = None
                with service._lock:
                    prior = service._answers.get(key) if key else None
                    if key and prior is None:
                        if key in service._pending:
                            waiting = service._pending[key]
                        else:
                            service._pending[key] = threading.Event()
                    entry["replay"] = prior is not None or waiting is not None
                    service.log.append(entry)
                if waiting is not None:
                    waiting.wait(30)
                    with service._lock:
                        prior = service._answers.get(key)
                if prior is None:
                    prior = service._answer(self.command, self.path, entry)
                    if key:
                        with service._lock:
                            service._answers.setdefault(key, prior)
                            service._pending.pop(key).set()
                status, headers, out = prior
                if self.path.startswith("/trickle"):
                    out = b"x" * 20
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                if self.path.startswith("/trickle"):
                    for byte in out:
                        self.wfile.write(bytes([byte]))
                        self.wfile.flush()
                        time.sleep(service.trickle_seconds)
                else:
                    self.wfile.write(out)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _handle

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.origin = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def _answer(self, method: str, path: str, entry: dict) -> tuple[int, dict, bytes]:
        if path.startswith("/echo-auth"):
            seen = entry["headers"].get("authorization", "")
            return 200, {"Content-Type": "application/json"}, json.dumps(
                {"you_sent": seen}).encode()
        if path.startswith("/redirect"):
            return 302, {"Location": self.redirect_to}, b""
        if path.startswith("/status/"):
            code = int(path.split("/")[2])
            return code, {"Content-Type": "application/json"}, json.dumps({"status": code}).encode()
        if path.startswith("/slow"):
            time.sleep(self.slow_seconds)
        return 200, {"Content-Type": "application/json"}, json.dumps(
            {"ok": True, "method": method, "path": path, "n": len(self.log)}).encode()

    def effects(self) -> list[dict]:
        """Requests that did something: everything but replays of a key already seen."""
        return [e for e in self.log if not e["replay"]]

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
