#!/usr/bin/env python3
"""Purser approvals on your own device: browser passkeys and waiting-work notices.

Standalone: needs only Python 3 and the `cryptography` package.

    python3 purser_person.py pair --gateway 192.168.1.20:8743 --code ABCDE-FGHJK
    python3 purser_person.py run

`pair` shows the gateway certificate's fingerprint for you to compare with
the one on the gateway's screen, pins that certificate, creates a passkey with
the browser's local-device or nearby-phone chooser through localhost, and
enrolls with the one-time code. `run` serves a page on localhost listing the
approvals waiting for you. It shows the gateway's exact description of each,
and Approve or Decline asks for user-verified passkey authentication to sign it.

Private passkey material stays with its authenticator/provider, outside Purser.
The page is served only on localhost. The helper's separate session state is
kept in ~/.purser-person.json (readable only by you).
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import http.server
import itertools
import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path
from urllib.parse import parse_qs, urlparse

PAGE_PORT = 8790
ORIGIN = f"http://localhost:{PAGE_PORT}"
STATE = Path.home() / ".purser-person.json"
REMOTE_PREFIX = b"purser-remote-v1\n"
APPROVAL_PREFIX = b"purser-approval-v1\n"
PERSON_PREFIX = b"purser-person-v1\n"
NOTICE_VULNERABILITIES = frozenset({"notice_private", "notice_script_data", "notice_repeat",
                                    "notice_ack_failure", "notice_ignore_recovery", "notice_partial",
                                    "notice_keep_dead_handles"})
PAGE_VULNERABILITIES = frozenset({"device_any_host", "device_any_origin", "device_framed", "device_stale_display",
                                  "enroll_code_in_query"})  # the phone link carries its code where servers see it
NOTICE_SCRIPT = '''on run argv
display notification (item 2 of argv) with title (item 1 of argv)
end run'''
PENDING_NOTICE = ("Purser: review needed", "Requests are waiting. Review the Purser approvals page.")
RECOVERY_NOTICE = ("Purser: account recovery", "A recovery is waiting. Open the Purser approvals page to review it.")


class MacNotices:
    """Only presentation data reaches osascript; no shell or approval action."""
    def __init__(self, vulns=()):
        self.vulns = set(vulns)

    def send(self, title, body):
        if sys.platform != "darwin":
            return "unsupported"
        command = ["/usr/bin/osascript", "-e", NOTICE_SCRIPT, title, body]
        if "notice_script_data" in self.vulns:
            command = ["/usr/bin/osascript", "-e", f'display notification "{body}" with title "{title}"']
        try:
            result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=5, check=False, shell=False)
            return "submitted" if result.returncode == 0 else "failed"
        except (OSError, subprocess.TimeoutExpired):
            return "failed"


class NoticeMonitor:
    """Read-only polling, independent of whether a browser page is open."""
    def __init__(self, device, sink=None, *, vulns=(), now=time.monotonic):
        flags = set(vulns)
        if flags - NOTICE_VULNERABILITIES:
            raise ValueError("unknown notification test control")
        self.device, self.vulns = device, flags
        self.sink = sink or MacNotices(flags)
        self.now = now
        self.seen, self.recoveries = set(), set()
        self.waiting = set()
        self.retry_at = 0
        self.stopping = threading.Event()
        self.lock = threading.Lock()
        self.state = {"stale": True, "pending": 0, "recoveries": 0, "delivery": "not_started",
                      "message": "Checking the gateway for waiting work."}
        self.last_printed = None

    def publish(self, **fields):
        with self.lock:
            self.state.update(fields)
            message = self.state["message"]
            delivery = self.state["delivery"]
        if (message, delivery) != self.last_printed:
            suffix = (" Desktop notification failed; the helper will retry." if delivery == "failed" else
                      " Desktop notifications are unavailable on this platform." if delivery == "unsupported" else "")
            print(message + suffix, flush=True)
            self.last_printed = (message, delivery)

    def status(self):
        with self.lock:
            return dict(self.state)

    def step(self):
        try:
            snapshot = self.device.notice_snapshot(partial="notice_partial" in self.vulns,
                                                  keep_dead="notice_keep_dead_handles" in self.vulns)
            stale = snapshot["pending"] is None
            waiting = self.waiting if stale else {p["approval"] for p in snapshot["pending"]}
            recoveries = {r["recovery"] for r in snapshot["recoveries"]}
        except Exception:
            # Exception text may contain untrusted fields or transport details.
            self.publish(stale=True, message=("RECOVERY WAITING (last checked): the gateway is unavailable."
                         if self.recoveries else "Purser cannot check the gateway. Waiting work may be unseen."))
            return False
        if "notice_ignore_recovery" in self.vulns:
            recoveries = set()
        new_recovery = recoveries - self.recoveries
        new_pending = set() if stale else waiting - self.seen
        if "notice_repeat" in self.vulns:
            new_pending = waiting
        self.waiting = waiting
        self.publish(stale=stale, pending=len(waiting), recoveries=len(recoveries),
                     message=("RECOVERY WAITING: open the Purser page and review it." if recoveries else
                              "Purser cannot check all requests. Waiting work may be unseen." if stale else
                              "Purser requests are waiting for your review." if waiting else
                              "Purser has no waiting requests or recoveries."))
        if new_recovery or new_pending:
            if self.now() < self.retry_at:
                return False
            title, body = RECOVERY_NOTICE if new_recovery else PENDING_NOTICE
            if "notice_private" in self.vulns and snapshot["pending"]:
                body = json.dumps(snapshot["pending"])
            try:
                delivery = self.sink.send(title, body)
            except Exception:
                delivery = "failed"
            self.publish(delivery=delivery)
            if delivery == "failed":
                self.retry_at = self.now() + 30
                if "notice_ack_failure" not in self.vulns:
                    return False
        if not stale:
            self.seen = waiting
        self.recoveries = recoveries
        return not stale

    def run(self, interval=4):
        while not self.stopping.is_set():
            self.step()
            self.stopping.wait(interval)

    def start(self):
        thread = threading.Thread(target=self.run, daemon=True)
        thread.start()
        return thread


# ---- the gateway protocol (the parts a person's device needs) ---------------

def send_frame(sock, obj: dict) -> None:
    body = json.dumps(obj, separators=(",", ":")).encode()
    sock.sendall(struct.pack(">I", len(body)) + body)


def recv_frame(sock) -> dict:
    def exact(n):
        buf = b""
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("gateway closed the connection")
            buf += chunk
        return buf
    (length,) = struct.unpack(">I", exact(4))
    return json.loads(exact(length))


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def approval_challenge(aid: str, op: str, fingerprint: str, display_text: str,
                       approve: bool) -> tuple[bytes, str]:
    """What the passkey signs: SHA-256 of the gateway's approval message."""
    digest = hashlib.sha256(display_text.encode()).hexdigest()
    fields = [aid, op, fingerprint, digest, "approve" if approve else "decline"]
    message = APPROVAL_PREFIX + json.dumps(fields, separators=(",", ":")).encode()
    return hashlib.sha256(message).digest(), digest


def person_challenge(peer: str, nonce: str, action: str, target: str) -> bytes:
    """What the passkey signs for an action on the person's own devices."""
    message = PERSON_PREFIX + json.dumps([peer, nonce, action, target],
                                         separators=(",", ":")).encode()
    return hashlib.sha256(message).digest()


def root_challenge(request: str, fingerprint: str, display_text: str, approve: bool):
    digest = hashlib.sha256(display_text.encode()).hexdigest()
    message = b"purser-root-v1\n" + json.dumps(
        [request, fingerprint, digest, "approve" if approve else "decline"],
        separators=(",", ":")).encode()
    return hashlib.sha256(message).digest(), digest


def account_challenge(request: str, fingerprint: str, display_text: str, approve: bool):
    digest = hashlib.sha256(display_text.encode()).hexdigest()
    message = b"purser-account-v1\n" + json.dumps(
        [request, fingerprint, digest, "approve" if approve else "decline"],
        separators=(",", ":")).encode()
    return hashlib.sha256(message).digest(), digest


def connect(host: str, port: int, cert_pem: str):
    """TLS to the gateway, trusting only its pinned certificate."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cadata=cert_pem)
    ctx.check_hostname = False  # the pinned certificate is the only one trusted
    raw = socket.create_connection((host, port), timeout=15)
    return ctx.wrap_socket(raw)


class Gateway:
    """A signed session to the gateway, as this person."""

    def __init__(self, state: dict):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self.state = state
        self.key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(state["session_key"]))
        self.lock = threading.Lock()
        self.sock = None
        self.ids = itertools.count(1)

    def _open(self):
        host, port = self.state["gateway"].rsplit(":", 1)
        self.sock = connect(host, int(port), self.state["certificate"])
        self.challenge = base64.b64decode(recv_frame(self.sock)["challenge"])
        self.seq = 0

    def call(self, op: str, handle: str | None = None, **args) -> dict:
        with self.lock:
            for attempt in (1, 2):
                try:
                    if self.sock is None:
                        self._open()
                    req = {"v": 1, "id": f"device-{next(self.ids)}", "op": op, "args": args}
                    if handle:
                        req["handle"] = handle
                    text = json.dumps(req)
                    self.seq += 1
                    peer = self.state["peer"]
                    message = b"".join([REMOTE_PREFIX, base64.b64encode(self.challenge), b"\n",
                                        str(self.seq).encode(), b"\n", peer.encode(), b"\n",
                                        text.encode()])
                    send_frame(self.sock, {"req": text, "proof": {
                        "peer": peer, "seq": self.seq, "sig": b64(self.key.sign(message))}})
                    return recv_frame(self.sock)
                except (OSError, ConnectionError):
                    self.sock = None
                    if attempt == 2:
                        raise

    def refresh_handles(self) -> list:
        """This person's live roots now. The ones saved at pairing go stale: roots are approved, expire
        and are revoked afterwards. If the gateway refuses to say, the last known ones stay."""
        r = self.call("root.mine")
        if r.get("ok"):
            self.state["handles"] = r["result"]["grants"]
        return self.state.setdefault("handles", [])

    @property
    def handle(self) -> str:
        return self.refresh_handles()[0]["handle"]


# ---- a QR code for adding a phone (D33-C1), without a dependency -------------------
#
# Byte mode, error correction level M, versions 1-10 (up to 213 bytes, ample for a
# portal link). Follows ISO/IEC 18004; tests decode the output with zbarimg.

_QR_M = {  # version: (EC codewords per block, [(blocks, data codewords per block), ...])
    1: (10, [(1, 16)]), 2: (16, [(1, 28)]), 3: (26, [(1, 44)]), 4: (18, [(2, 32)]),
    5: (24, [(2, 43)]), 6: (16, [(4, 27)]), 7: (18, [(4, 31)]), 8: (22, [(2, 38), (2, 39)]),
    9: (22, [(3, 36), (2, 37)]), 10: (26, [(4, 43), (1, 44)]),
}
_QR_ALIGN = {1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34],
             7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50]}


def _gf_mul(x: int, y: int) -> int:
    z = 0
    for i in reversed(range(8)):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        z ^= ((y >> i) & 1) * x
    return z


def _rs_remainder(data: list[int], degree: int) -> list[int]:
    divisor = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for j in range(degree):
            divisor[j] = _gf_mul(divisor[j], root)
            if j + 1 < degree:
                divisor[j] ^= divisor[j + 1]
        root = _gf_mul(root, 0x02)
    result = [0] * degree
    for b in data:
        factor = b ^ result.pop(0)
        result.append(0)
        for i, coef in enumerate(divisor):
            result[i] ^= _gf_mul(coef, factor)
    return result


def _qr_codewords(data: bytes, version: int) -> list[int]:
    ec_len, groups = _QR_M[version]
    capacity = sum(n * k for n, k in groups)
    bits = [0, 1, 0, 0]  # byte mode
    count_bits = 8 if version < 10 else 16
    bits += [(len(data) >> i) & 1 for i in reversed(range(count_bits))]
    for b in data:
        bits += [(b >> i) & 1 for i in reversed(range(8))]
    bits += [0] * min(4, capacity * 8 - len(bits))
    bits += [0] * (-len(bits) % 8)
    words = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]
    pad = 0xEC
    while len(words) < capacity:
        words.append(pad)
        pad ^= 0xEC ^ 0x11
    blocks, at = [], 0
    for n, k in groups:
        for _ in range(n):
            blocks.append(words[at:at + k])
            at += k
    ecs = [_rs_remainder(b, ec_len) for b in blocks]
    out = [b[i] for i in range(max(map(len, blocks))) for b in blocks if i < len(b)]
    return out + [e[i] for i in range(ec_len) for e in ecs]


def _qr_mask(m: int, x: int, y: int) -> bool:
    return [(x + y) % 2 == 0, y % 2 == 0, x % 3 == 0, (x + y) % 3 == 0,
            (x // 3 + y // 2) % 2 == 0, x * y % 2 + x * y % 3 == 0,
            (x * y % 2 + x * y % 3) % 2 == 0, ((x + y) % 2 + x * y % 3) % 2 == 0][m]


def _qr_penalty(grid: list[list[bool]]) -> int:
    size, score = len(grid), 0
    lines = grid + [list(col) for col in zip(*grid)]
    finder = [True, False, True, True, True, False, True]
    for line in lines:
        run, prev = 0, None
        for v in line + [None]:
            if v == prev:
                run += 1
            else:
                if prev is not None and run >= 5:
                    score += 3 + run - 5
                run, prev = 1, v
        padded = [False] * 4 + line + [False] * 4
        for i in range(len(padded) - 10):
            window = padded[i:i + 11]
            if window == [False] * 4 + finder or window == finder + [False] * 4:
                score += 40
    for y in range(size - 1):
        for x in range(size - 1):
            if grid[y][x] == grid[y][x + 1] == grid[y + 1][x] == grid[y + 1][x + 1]:
                score += 3
    dark = sum(map(sum, grid))
    score += 10 * (abs(dark * 20 - size * size * 10) // (size * size))
    return score


def qr_matrix(text: str) -> list[str]:
    """The QR code for `text`, as rows of '1' (dark) and '0' (light), without the quiet zone."""
    data = text.encode("utf-8")
    version = next((v for v in _QR_M if 4 + (8 if v < 10 else 16) + 8 * len(data)
                    <= 8 * sum(n * k for n, k in _QR_M[v][1])), None)
    if version is None:
        raise ValueError("too long for a QR code here")
    size = 17 + 4 * version
    grid = [[False] * size for _ in range(size)]
    fixed = [[False] * size for _ in range(size)]

    def put(x, y, dark):
        grid[y][x], fixed[y][x] = dark, True

    for i in range(size):
        put(6, i, i % 2 == 0)
        put(i, 6, i % 2 == 0)
    for cx, cy in ((3, 3), (size - 4, 3), (3, size - 4)):
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                x, y = cx + dx, cy + dy
                if 0 <= x < size and 0 <= y < size:
                    put(x, y, max(abs(dx), abs(dy)) not in (2, 4))
    centers = _QR_ALIGN[version]
    last = len(centers) - 1
    for i, cx in enumerate(centers):
        for j, cy in enumerate(centers):
            if (i, j) in ((0, 0), (0, last), (last, 0)):
                continue
            for dy in range(-2, 3):
                for dx in range(-2, 3):
                    put(cx + dx, cy + dy, max(abs(dx), abs(dy)) != 1)

    def format_bits(mask):  # level M is 00
        rem = mask
        for _ in range(10):
            rem = (rem << 1) ^ ((rem >> 9) * 0x537)
        bits = (mask << 10 | rem) ^ 0x5412
        bit = [(bits >> i) & 1 == 1 for i in range(15)]
        for i in range(6):
            put(8, i, bit[i])
        put(8, 7, bit[6])
        put(8, 8, bit[7])
        put(7, 8, bit[8])
        for i in range(9, 15):
            put(14 - i, 8, bit[i])
        for i in range(8):
            put(size - 1 - i, 8, bit[i])
        for i in range(8, 15):
            put(8, size - 15 + i, bit[i])
        put(8, size - 8, True)

    format_bits(0)  # reserve the format areas
    if version >= 7:
        rem = version
        for _ in range(12):
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
        bits = version << 12 | rem
        for i in range(18):
            a, b = size - 11 + i % 3, i // 3
            put(a, b, (bits >> i) & 1 == 1)
            put(b, a, (bits >> i) & 1 == 1)
    words = _qr_codewords(data, version)
    i, right = 0, size - 1
    while right >= 1:
        if right == 6:
            right = 5
        for vert in range(size):
            for j in range(2):
                x = right - j
                y = size - 1 - vert if ((right + 1) & 2) == 0 else vert
                if not fixed[y][x] and i < len(words) * 8:
                    grid[y][x] = (words[i >> 3] >> (7 - (i & 7))) & 1 == 1
                    i += 1
        right -= 2
    data_grid = [row[:] for row in grid]
    best = None
    for mask in range(8):
        for y in range(size):
            for x in range(size):
                grid[y][x] = data_grid[y][x] ^ (not fixed[y][x] and _qr_mask(mask, x, y))
        format_bits(mask)
        score = _qr_penalty(grid)
        if best is None or score < best[0]:
            best = (score, mask)
    mask = best[1]
    for y in range(size):
        for x in range(size):
            grid[y][x] = data_grid[y][x] ^ (not fixed[y][x] and _qr_mask(mask, x, y))
    format_bits(mask)
    return ["".join("1" if v else "0" for v in row) for row in grid]


def phone_link(portal: str, code: str, vulns=()) -> str:
    """The portal link a phone opens to enroll: the code in the fragment, never sent to a server."""
    if "enroll_code_in_query" in vulns:
        return f"{portal}/?enroll={code}"
    return f"{portal}/#enroll={code}"


# ---- the pages ----------------------------------------------------------------

PAGE = """<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Purser approvals</title>
<style>
 :root { --bg:#fbfaf7; --fg:#1d1d1b; --muted:#6b6a65; --line:#dedbd2; --accent:#2f5d50; --warn:#9a3b2f; }
 @media (prefers-color-scheme: dark) { :root { --bg:#161614; --fg:#ecebe6; --muted:#a3a19a; --line:#34332f; --accent:#7fb8a6; --warn:#e08b7d; } }
 body { background:var(--bg); color:var(--fg); font:16px/1.5 -apple-system, system-ui, sans-serif; margin:0; padding:24px 16px; }
 main { max-width:720px; margin:0 auto; }
 h1 { font-size:20px; margin:0 0 4px; } p.sub { color:var(--muted); margin:0 0 20px; }
 .item { border:1px solid var(--line); border-radius:10px; padding:12px 14px; margin:8px 0; cursor:pointer; }
 .item:hover { border-color:var(--accent); }
 pre { white-space:pre-wrap; word-break:break-word; border:1px solid var(--line); border-radius:10px; padding:14px; font:14px/1.45 ui-monospace, Menlo, monospace; }
 button { font:inherit; padding:10px 18px; border-radius:8px; border:1px solid var(--line); background:transparent; color:var(--fg); margin-right:8px; cursor:pointer; }
 button.yes { background:var(--accent); border-color:var(--accent); color:var(--bg); }
 .msg { margin-top:14px; } .err { color:var(--warn); }
 h2 { font-size:16px; margin:24px 0 4px; } .warn { border-color:var(--warn); }
 .code { font:600 22px ui-monospace, Menlo, monospace; letter-spacing:1px; }
</style></head><body><main>
<h1>Purser approvals</h1><p class="sub" id="who"></p>
<label>Passkey location <select id="passkey-location">
<option value="any">Choose in the browser</option>
<option value="phone">iPhone or another phone (QR)</option>
<option value="device">This device</option>
</select></label>
<p class="sub">Your browser provides the passkey prompt and any QR code. Review the request here before authenticating.</p>
<p id="notice" role="alert"></p>
<div id="view"></div>
<script>
const MODE = "__MODE__";
const b64u = s => Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/') + '==='.slice((s.length+3)%4)), c => c.charCodeAt(0));
const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
const b64url = buf => b64(buf).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');
const view = document.getElementById('view');
function el(tag, text, cls) { const e = document.createElement(tag); if (text !== undefined) e.textContent = text; if (cls) e.className = cls; return e; }
function passkeyCreationOptions() {
  const location = document.getElementById('passkey-location').value;
  const options = {userVerification: 'required', residentKey: 'preferred'};
  if (location === 'phone') options.authenticatorAttachment = 'cross-platform';
  if (location === 'device') options.authenticatorAttachment = 'platform';
  return options;
}
function passkeyRequestOptions(challenge, credentialId) {
  const options = {challenge: b64u(challenge), rpId: 'localhost',
    allowCredentials: [{type: 'public-key', id: b64u(credentialId)}],
    userVerification: 'required', timeout: 60000};
  if (document.getElementById('passkey-location').value === 'phone') {
    options.hints = ['hybrid'];
    options.allowCredentials[0].transports = ['hybrid'];
  }
  return options;
}

async function enroll() {
  const info = await (await fetch('/info')).json();
  document.getElementById('who').textContent = 'Create a passkey for ' + info.person + '. You can save it on this device or use your phone.';
  const b = el('button', 'Create passkey', 'yes'); view.append(b);
  const msg = el('p', '', 'msg'); view.append(msg);
  b.onclick = async () => {
    try {
      const cred = await navigator.credentials.create({publicKey: {
        rp: {id: 'localhost', name: 'Purser'},
        user: {id: crypto.getRandomValues(new Uint8Array(16)), name: info.person, displayName: info.person},
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        pubKeyCredParams: [{type: 'public-key', alg: -7}],
        authenticatorSelection: passkeyCreationOptions(),
        attestation: 'none', timeout: 120000}});
      const r = await fetch('/enrolled', {method: 'POST', body: JSON.stringify({
        credential_id: b64url(cred.rawId), public_key: b64(cred.response.getPublicKey())})});
      msg.textContent = (await r.json()).message;
    } catch (e) { msg.textContent = 'Passkey creation failed: ' + e; msg.className = 'msg err'; }
  };
}

async function list() {
  const r = await (await fetch('/pending')).json();
  document.getElementById('who').textContent = 'Signed in as ' + r.person + '. Waiting for you: ' + r.pending.length;
  view.replaceChildren();
  if (!r.pending.length) view.append(el('p', 'Nothing waiting. This page checks every few seconds.', 'sub'));
  for (const p of r.pending) {
    const d = el('div', '', 'item');
    d.append(el('strong', p.op), el('div', 'Asked by ' + p.requested_by.join(' > '), 'sub'));
    d.onclick = () => show(p.approval); view.append(d);
  }
  view.append(await devices());
  const accounts = await (await fetch('/accounts')).json();
  if (accounts.accounts.length) view.append(el('h2', 'Your accounts'));
  for (const a of accounts.accounts) {
    const row = el('div', '', 'item');
    row.append(el('strong', a.name), el('pre', JSON.stringify(a, null, 2)));
    for (const action of (a.interim ? ['adopt', 'revoke'] : ['revoke'])) {
      const button = el('button', action === 'adopt' ? 'Review ownership' : 'Review revocation');
      button.onclick = async () => {
        const r = await (await fetch('/account-action', {method: 'POST',
          body: JSON.stringify({name: a.name, action})})).json();
        if (r.request) show(r.request); else alert(r.message);
      };
      row.append(button);
    }
    view.append(row);
  }
  view.append(await documents());
  const mine = await (await fetch('/grants')).json();
  if (mine.grants.length) view.append(el('h2', 'Your grants'));
  for (const g of mine.grants) {
    const row = el('div', '', 'item');
    row.append(el('strong', g.grant), el('pre', JSON.stringify(g.bounds, null, 2)));
    const stop = el('button', 'Revoke with passkey');
    stop.onclick = () => act('revoke_root', g.grant);
    row.append(stop); view.append(row);
  }
}

function shareSpec(object) {
  const person = prompt('Share ' + object + ' with which person?');
  if (!person) return null;
  const level = confirm('Allow ' + person + ' to edit it? (Cancel: read only)') ? 'write' : 'read';
  const reshare = confirm('Allow ' + person + ' to share it further, never more widely? (Cancel: no)');
  return JSON.stringify({object, person, level, reshare});
}

async function documents() {
  const r = await (await fetch('/objects')).json();
  const box = el('div');
  const shareable = r.owned.map(o => ({object: o, note: 'yours'})).concat(
    r.received.filter(s => s.reshare).map(s => ({object: s.object, note: 'shared by ' + s.grantor + ', ' + s.level})));
  if (!shareable.length && !r.received.length && !r.granted.length) return box;
  box.append(el('h2', 'Your documents'));
  for (const d of shareable) {
    const row = el('div', '', 'item');
    row.append(el('strong', d.object), el('div', d.note, 'sub'));
    const b = el('button', 'Share');
    b.onclick = () => { const spec = shareSpec(d.object); if (spec) act('share_object', spec); };
    row.append(b); box.append(row);
  }
  for (const s of r.received.filter(s => !s.reshare)) {
    box.append(el('div', s.object + ': shared by ' + s.grantor + ', ' + s.level + ' (no re-share)', 'item sub'));
  }
  for (const s of r.granted) {
    const row = el('div', '', 'item');
    row.append(el('strong', s.object + ' → ' + s.person),
               el('div', s.level + (s.reshare ? ', may re-share' : ''), 'sub'));
    const x = el('button', 'Revoke share'); x.onclick = () => act('revoke_share', s.share);
    row.append(x); box.append(row);
  }
  return box;
}

async function devices() {
  const r = await (await fetch('/devices')).json();
  const box = el('div');
  for (const rec of r.recoveries) {
    const w = el('div', '', 'item warn');
    w.append(el('strong', 'Someone asked the operator to add a device for you'),
             el('div', 'It can complete in ' + (rec.ready_in / 3600).toFixed(1) + ' hours. If this was not you, cancel it.', 'sub'));
    const c = el('button', 'Cancel it with passkey', 'yes');
    c.onclick = () => act('cancel_recovery', rec.recovery);
    w.append(c); box.prepend(w);
  }
  box.append(el('h2', 'Your devices'));
  for (const d of r.devices) {
    const row = el('div', '', 'item');
    row.append(el('strong', d.device + (d.current ? ' (this one)' : '')),
               el('div', d.kind + ', added by ' + d.added_by + ', ' + d.status, 'sub'));
    if (d.status === 'active') {
      const x = el('button', 'Remove'); x.onclick = () => act('revoke_device', d.device); row.append(x);
    }
    if (d.status === 'pending' && d.fingerprint) {
      row.classList.add('warn');
      row.append(el('div', 'Waiting for you to confirm' + (d.label ? ' ("' + d.label + '", as it calls itself)' : '')
                    + '. Its fingerprint: ' + d.fingerprint, 'sub'));
      const c = el('button', 'Confirm with passkey', 'yes'); c.onclick = () => act('confirm_device', d.device); row.append(c);
    }
    box.append(row);
  }
  const add = el('button', 'Add a device'); add.onclick = () => act('pair', '');
  box.append(add);
  return box;
}

function qrCanvas(rows) {
  const scale = 6, quiet = 4, n = rows.length + 2 * quiet;
  const c = document.createElement('canvas');
  c.width = c.height = n * scale;
  const g = c.getContext('2d');
  g.fillStyle = '#fff'; g.fillRect(0, 0, c.width, c.height);
  g.fillStyle = '#000';
  rows.forEach((row, y) => { for (let x = 0; x < row.length; x++) {
    if (row[x] === '1') g.fillRect((x + quiet) * scale, (y + quiet) * scale, scale, scale);
  } });
  c.setAttribute('aria-label', 'QR code for adding a phone');
  return c;
}

async function act(action, target) {
  clearInterval(timer);
  const c = await (await fetch('/action?action=' + action + '&target=' + encodeURIComponent(target))).json();
  if (!c.nonce) { view.replaceChildren(el('p', c.message, 'msg err')); return; }
  view.replaceChildren(el('pre', c.display));
  const yes = el('button', 'Confirm with passkey', 'yes'), back = el('button', 'Back');
  const msg = el('p', '', 'msg');
  view.append(yes, back, msg);
  back.onclick = () => { list(); timer = setInterval(list, 4000); };
  yes.onclick = async () => {
    try {
      const a = await navigator.credentials.get({publicKey: passkeyRequestOptions(c.challenge, c.credential_id)});
      const res = await (await fetch('/act', {method: 'POST', body: JSON.stringify({nonce: c.nonce,
        client_data_json: b64(a.response.clientDataJSON), authenticator_data: b64(a.response.authenticatorData),
        signature: b64(a.response.signature)})})).json();
      msg.textContent = res.message; msg.className = res.ok ? 'msg' : 'msg err';
      if (res.code) { yes.remove(); view.append(el('p', res.code, 'code'), el('p', res.detail, 'sub')); }
      if (res.qr) view.append(qrCanvas(res.qr), el('p', res.link, 'sub'));
    } catch (e) { msg.textContent = 'Not done: ' + e; msg.className = 'msg err'; }
  };
}

async function show(id) {
  clearInterval(timer);
  const r = await (await fetch('/approval?id=' + encodeURIComponent(id))).json();
  if (typeof r.display !== 'string' || !r.display) {
    const back = el('button', 'Back');
    back.onclick = () => { list(); timer = setInterval(list, 4000); };
    view.replaceChildren(el('p', 'Request unavailable. Reload it before approving.', 'msg err'), back);
    return;
  }
  view.replaceChildren(el('pre', r.display));
  const yes = el('button', 'Approve with passkey', 'yes'), no = el('button', 'Decline'), back = el('button', 'Back');
  const msg = el('p', '', 'msg');
  view.append(yes, no, back, msg);
  back.onclick = () => { list(); timer = setInterval(list, 4000); };
  const decide = async approve => {
    try {
      const c = await (await fetch('/challenge?id=' + encodeURIComponent(id) + '&approve=' + approve)).json();
      const a = await navigator.credentials.get({publicKey: passkeyRequestOptions(c.challenge, c.credential_id)});
      const res = await (await fetch('/decide', {method: 'POST', body: JSON.stringify({id, approve,
        client_data_json: b64(a.response.clientDataJSON), authenticator_data: b64(a.response.authenticatorData),
        signature: b64(a.response.signature)})})).json();
      msg.textContent = res.message; msg.className = res.ok ? 'msg' : 'msg err';
    } catch (e) { msg.textContent = 'Not decided: ' + e; msg.className = 'msg err'; }
  };
  yes.onclick = () => decide(true); no.onclick = () => decide(false);
}

let timer;
async function noticeStatus() {
  const banner = document.getElementById('notice');
  try {
    const r = await (await fetch('/notices')).json();
    banner.textContent = r.message + (r.delivery === 'failed' ? ' Desktop notification failed; it will retry.' :
      r.delivery === 'unsupported' ? ' Desktop notifications are unavailable here.' : '');
    banner.className = r.stale || r.recoveries || r.delivery === 'failed' ? 'msg err' : 'sub';
  } catch (e) {
    banner.textContent = 'Purser cannot check for warnings. The helper may be offline.';
    banner.className = 'msg err';
  }
}
if (MODE === 'enroll') enroll(); else {
  list(); timer = setInterval(list, 4000);
  noticeStatus(); setInterval(noticeStatus, 4000);
}
</script></main></body></html>"""


class Pages(http.server.BaseHTTPRequestHandler):
    device = None  # set to the Device serving these pages

    def log_message(self, *args):
        pass

    def _send(self, status: int, body, kind="application/json"):
        data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if "device_framed" not in self.device.vulns:
            self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; "
                             "style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; "
                             "base-uri 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if not self._local_request():
            return
        url = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        try:
            status, body = self.device.get(url.path, q)
        except Exception as exc:  # report, don't crash the page server
            status, body = 500, {"ok": False, "message": f"{type(exc).__name__}: {exc}"}
        kind = "text/html" if isinstance(body, str) else "application/json"
        self._send(status, body, kind)

    def do_POST(self):
        if not self._local_request(post=True):
            return
        length = int(self.headers.get("Content-Length", 0))
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
            status, body = self.device.post(urlparse(self.path).path, payload)
        except Exception as exc:
            status, body = 500, {"ok": False, "message": f"{type(exc).__name__}: {exc}"}
        self._send(status, body)

    def _local_request(self, *, post=False):
        host = f"localhost:{self.server.server_address[1]}"
        if self.headers.get("Host") != host and "device_any_host" not in self.device.vulns:
            self._send(403, {"ok": False, "message": "Use the local Purser page."})
            return False
        if post and self.headers.get("Origin") != "http://" + host and "device_any_origin" not in self.device.vulns:
            self._send(403, {"ok": False, "message": "Use the local Purser page."})
            return False
        return True


class Device:
    """The person's side: pairing, then showing and deciding approvals."""

    def __init__(self, state: dict | None = None, port: int = PAGE_PORT, *, vulns=()):
        self.state = state or {}
        self.port = port
        self.vulns = set(vulns)
        if self.vulns - PAGE_VULNERABILITIES:
            raise ValueError("unknown device page test control")
        self.shown: dict[str, dict] = {}  # approval id -> exactly what the page displayed
        self.actions: dict[str, dict] = {}  # nonce -> the action the page displayed
        self.approval_handles: dict[str, str] = {}
        self.enrolled = threading.Event()
        self.enrollment: dict = {}
        self.gateway = Gateway(self.state) if "session_key" in self.state else None
        self.monitor = None

    def notice_snapshot(self, *, partial=False, keep_dead=False):
        def read(op, handle=None):
            reply = self.gateway.call(op, handle)
            if (op == "approval.pending" and not reply.get("ok")
                    and reply.get("error", {}).get("code") == "denied"
                    and reply.get("error", {}).get("reason") in {"expired", "revoked"}):
                if not keep_dead:
                    self.state["handles"] = [h for h in self.state.get("handles", []) if h["handle"] != handle]
                return {"pending": []}
            field = {"hello": "features", "root.mine": "grants", "device.list": "recoveries"}.get(op, "pending")
            result = reply.get("result")
            if not reply.get("ok") or not isinstance(result, dict) or not isinstance(result.get(field), list):
                if partial:
                    return {field: []}
                raise RuntimeError("notice status unavailable")
            return result
        # Recovery discovery never depends on effect grants still being live.
        devices = read("device.list")
        try:
            features = read("hello").get("features", [])
            if "root_requests" in features:
                self.state["handles"] = read("root.mine").get("grants", [])
            pending = {}
            for handle in list(self.state.get("handles", [])):
                for item in read("approval.pending", handle["handle"]).get("pending", []):
                    pending[item["approval"]] = item
            for feature, op in (("root_requests", "root.pending"), ("account_changes", "account.pending")):
                if feature in features:
                    for item in read(op).get("pending", []):
                        pending[item["request"]] = {**item, "approval": item["request"]}
            return {"pending": list(pending.values()), "recoveries": devices.get("recoveries", [])}
        except Exception:
            return {"pending": None, "recoveries": devices.get("recoveries", [])}

    def effect_approvals(self) -> list:
        """Every effect waiting under any of this person's live roots; notes which root each is under."""
        pending, under = [], {}
        for handle in self.gateway.refresh_handles():
            r = self.gateway.call("approval.pending", handle["handle"])
            found = r.get("result", {}).get("pending", [])
            under.update({p["approval"]: handle["handle"] for p in found})
            pending.extend(found)
        self.approval_handles = under
        return pending

    def approval_handle(self, approval: str) -> str:
        if approval not in self.approval_handles:
            self.effect_approvals()
        return self.approval_handles.get(approval) or self.gateway.handle

    # Pages ask for these.
    def get(self, path, q):
        if path == "/notices":
            return 200, (self.monitor.status() if self.monitor else
                         {"stale": True, "pending": 0, "recoveries": 0, "delivery": "not_started",
                          "message": "Background monitoring is not running."})
        if path == "/":
            return 200, PAGE.replace("__MODE__", "run" if self.gateway else "enroll")
        if path == "/info":
            return 200, {"person": self.state.get("person", "you")}
        if path == "/pending":
            pending = self.effect_approvals()
            hello = self.gateway.call("hello")
            if "root_requests" in hello.get("result", {}).get("features", []):
                roots = self.gateway.call("root.pending")
                pending.extend({**v, "approval": v["request"]} for v in roots.get("result", {}).get("pending", []))
            if "account_changes" in hello.get("result", {}).get("features", []):
                changes = self.gateway.call("account.pending")
                pending.extend({**v, "approval": v["request"]} for v in changes.get("result", {}).get("pending", []))
            return 200, {"person": self.state["peer"], "pending": pending}
        if path == "/accounts":
            hello = self.gateway.call("hello")
            if "account_changes" not in hello.get("result", {}).get("features", []):
                return 200, {"accounts": []}
            return 200, self.gateway.call("account.mine").get("result", {"accounts": []})
        if path == "/grants":
            hello = self.gateway.call("hello")
            if "root_requests" not in hello.get("result", {}).get("features", []):
                return 200, {"grants": []}
            r = self.gateway.call("root.mine")
            handles = r.get("result", {}).get("grants", [])
            self.state["handles"] = handles
            return 200, {"grants": [{"grant": g["grant"], "bounds": {k: v for k, v in g.items()
                                    if k not in {"handle", "grant"}}} for g in handles]}
        if path == "/approval":
            if "device_stale_display" not in self.vulns:
                self.shown.pop(q["id"], None)
            root = q["id"].startswith("root-")
            account = q["id"].startswith("account-")
            handle = None if root or account else self.approval_handle(q["id"])
            r = (self.gateway.call("account.show", request=q["id"]) if account else
                 self.gateway.call("root.show", request=q["id"]) if root else
                 self.gateway.call("approval.show", handle, approval=q["id"]))
            if not r.get("ok"):
                return 400, {"ok": False, "message": str(r.get("error"))}
            self.shown[q["id"]] = r["result"]  # the page shows exactly this
            self.shown[q["id"]]["root"] = root
            self.shown[q["id"]]["account"] = account
            self.shown[q["id"]]["handle"] = handle
            return 200, {"display": r["result"]["display"]}
        if path == "/challenge":
            rec = self.shown[q["id"]]
            approve = q.get("approve") == "true"
            if rec.get("account"):
                challenge, _ = account_challenge(q["id"], rec["fingerprint"], rec["display"], approve)
            elif rec.get("root"):
                challenge, _ = root_challenge(q["id"], rec["fingerprint"], rec["display"], approve)
            else:
                challenge, _ = approval_challenge(q["id"], rec["op"], rec["fingerprint"], rec["display"], approve)
            return 200, {"challenge": b64url(challenge), "credential_id": self.state["credential_id"]}
        if path == "/objects":
            hello = self.gateway.call("hello")
            if "object_shares" not in hello.get("result", {}).get("features", []):
                return 200, {"owned": [], "received": [], "granted": []}
            return 200, self.gateway.call("object.mine").get("result", {"owned": [], "received": [], "granted": []})
        if path == "/devices":
            r = self.gateway.call("device.list")
            return 200, r.get("result", {"devices": [], "recoveries": []})
        if path == "/action":
            r = self.gateway.call("person.challenge", action=q["action"],
                                  target=q.get("target", ""))
            if not r.get("ok"):
                return 400, {"ok": False, "message": f"Refused: {r['error']['reason']}"}
            c = r["result"]
            self.actions[c["nonce"]] = c  # sign exactly this action and target
            challenge = person_challenge(self.state["peer"], c["nonce"], c["action"], c["target"])
            return 200, {"nonce": c["nonce"], "display": c["display"],
                         "challenge": b64url(challenge),
                         "credential_id": self.state["credential_id"]}
        return 404, {"ok": False, "message": "not found"}

    def post(self, path, p):
        if path == "/account-action":
            if p.get("action") not in {"adopt", "revoke"}:
                return 400, {"message": "Unknown account action"}
            import secrets
            r = self.gateway.call("account.prepare", action=p["action"], name=p["name"],
                                  idem="device-" + secrets.token_urlsafe(18))
            return 200, r.get("result", {"message": "Account change refused"})
        if path == "/enrolled":
            self.enrollment = p
            self.enrolled.set()
            return 200, {"ok": True, "message": "Passkey created. Finishing pairing; see the terminal."}
        if path == "/decide":
            rec = self.shown[p["id"]]
            digest = hashlib.sha256(rec["display"].encode()).hexdigest()
            args = dict(approve=p["approve"], display_sha256=digest, passkey={
                                      k: p[k] for k in ("client_data_json", "authenticator_data",
                                                        "signature")})
            r = (self.gateway.call("account.decide", request=p["id"], **args) if rec.get("account") else
                 self.gateway.call("root.decide", request=p["id"], **args) if rec.get("root") else
                 self.gateway.call("approval.decide", rec["handle"], approval=p["id"], **args))
            if r.get("ok"):
                return 200, {"ok": True, "message": f"Done: {r['result']['status']}."}
            return 200, {"ok": False, "message": f"Refused: {r['error']['reason']}"}
        if path == "/act":
            c = self.actions.pop(p["nonce"])
            r = self.gateway.call("person.act", nonce=c["nonce"], passkey={
                k: p[k] for k in ("client_data_json", "authenticator_data", "signature")})
            if not r.get("ok"):
                return 200, {"ok": False, "message": f"Refused: {r['error']['reason']}"}
            res = r["result"]
            if res["action"] == "pair":
                fp = res["certificate_sha256"] or ""
                reply = {"ok": True, "message": "Pair the new device with this code:",
                         "code": res["code"],
                         "detail": f"Valid {int(res['expires_in'])} s. Gateway fingerprint: "
                                   + " ".join(fp[i:i + 4] for i in range(0, len(fp), 4))}
                if res.get("portal"):  # a phone scans this instead (D33-C1)
                    reply["link"] = phone_link(res["portal"], res["code"], self.vulns)
                    reply["qr"] = qr_matrix(reply["link"])
                    reply["message"] = ("Scan this with the phone's camera, or pair another computer "
                                        "with the code. Then confirm the new device here.")
                return 200, reply
            if res["action"] == "invite_agent":  # shown once (step 56); the agent asks for its scope
                inv = {**res["invitation"], "address": self.state["gateway"]}
                return 200, {"ok": True, "message": f"Give {inv['peer']} this invitation, privately:",
                             "code": inv["code"], "invitation": inv,
                             "detail": f"Valid once, for {int(inv['expires_in'])} s. It grants no operations: "
                                       "the agent asks you for what it needs."}
            if res["action"] == "confirm_device":
                return 200, {"ok": True, "message": f"Added {res['target']}. It can now sign in and approve."}
            if res["action"] == "revoke_device":
                return 200, {"ok": True, "message": f"Removed {res['target']}. "
                             f"Unused approvals it gave, now void: {res['voided']}."}
            if res["action"] == "revoke_root":
                return 200, {"ok": True, "message": f"Revoked {res['target']} and its delegates."}
            if res["action"] == "share_object":
                return 200, {"ok": True, "message": f"Shared as {res['share']}."}
            if res["action"] == "revoke_share":
                return 200, {"ok": True, "message": f"Revoked {res['target']} and everything relying on it."}
            return 200, {"ok": True, "message": "Recovery cancelled."}
        return 404, {"ok": False, "message": "not found"}

    def serve(self) -> http.server.ThreadingHTTPServer:
        handler = type("Handler", (Pages,), {"device": self})
        server = http.server.ThreadingHTTPServer(("127.0.0.1", self.port), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server

    def pair(self, gateway: str, code: str, cert_pem: str, person: str = "you",
             timeout: float = 300) -> dict:
        """Wait for the page to create the passkey, then enroll with the code."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        self.state["person"] = person
        if not self.enrolled.wait(timeout):
            raise TimeoutError("no passkey was created")
        session = Ed25519PrivateKey.generate()
        host, port = gateway.rsplit(":", 1)
        sock = connect(host, int(port), cert_pem)
        recv_frame(sock)  # the connection's challenge; pairing doesn't need it
        send_frame(sock, {"pair": {
            "code": code, "credential_id": self.enrollment["credential_id"],
            "public_key": self.enrollment["public_key"], "rp_id": "localhost", "origin": ORIGIN,
            "session_key": b64(session.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))}})
        reply = recv_frame(sock)
        sock.close()
        if "paired" not in reply:
            raise RuntimeError(f"pairing refused: {reply.get('error')}")
        if reply.get("status", "active") != "active":
            print(f"Added as {reply['device']}, waiting for you to confirm it on an enrolled device. "
                  f"This device's key fingerprint: {reply['fingerprint']}", flush=True)
        from cryptography.hazmat.primitives.serialization import NoEncryption, PrivateFormat
        self.state.update({
            "gateway": gateway, "certificate": cert_pem, "peer": reply["paired"],
            "handles": reply.get("handles", []), "credential_id": self.enrollment["credential_id"],
            "device": reply.get("device"), "status": reply.get("status", "active"),
            "session_key": b64(session.private_bytes(Encoding.Raw, PrivateFormat.Raw,
                                                     NoEncryption()))})
        self.gateway = Gateway(self.state)
        return self.state


def fetch_certificate(gateway: str) -> tuple[str, str]:
    """The gateway's certificate and its SHA-256 fingerprint, before trusting it."""
    host, port = gateway.rsplit(":", 1)
    pem = ssl.get_server_certificate((host, int(port)))
    return pem, hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()


def save(state: dict) -> None:
    STATE.write_text(json.dumps(state, indent=1))
    os.chmod(STATE, 0o600)


def prepare_account(device, args):
    """Secrets go over the person's pinned signed session, never browser JSON."""
    name = args.name if "/" in args.name else device.state["peer"] + "/" + args.name
    params, credential = {}, None
    if args.action == "add":
        if not args.origin:
            raise ValueError("HTTP add requires --origin; mail import is prepared inside Purser")
        params = {"kind": "http", "config": {"origin": args.origin}, "header": args.header,
                  "idempotent": args.idempotent, "window": args.window}
        credential = getpass.getpass("Credential value (not shown): ")
    elif args.action == "rotate":
        reply = device.gateway.call("account.mine")
        if not reply.get("ok"):
            return reply
        account = next((a for a in reply["result"]["accounts"] if a["name"] == name), None)
        if account is None:
            raise ValueError("Unknown account")
        credential = ({"username": getpass.getpass("SMTP username (not shown): "),
                       "password": getpass.getpass("New SMTP password (not shown): ")}
                      if account["kind"] == "mail" else getpass.getpass("New credential value (not shown): "))
    return device.gateway.call("account.prepare", action=args.action, name=name, params=params,
                               credential=credential, idem=args.idem)


CLIENT_VULNERABILITIES = frozenset({"client_invite_authority"})


def request_client_root(device, scope, idem):
    """Prepare the person's own exact finite root; their passkey still decides."""
    return device.gateway.call("root.request", person=device.state["peer"], scope=scope, idem=idem)


def invite_client(device, grant, name, expires_in, idem, *, vulnerabilities=()):
    """Use an existing derive root only to enroll a client with no operations."""
    if set(vulnerabilities) - CLIENT_VULNERABILITIES:
        raise ValueError("unknown client invitation vulnerability")
    reply = device.gateway.call("root.mine")
    if not reply.get("ok"):
        return reply
    chosen = next((g for g in reply["result"]["grants"] if g["grant"] == grant), None)
    if chosen is None:
        raise ValueError("unknown live owner root")
    bounds = {"ops": [], "objects": [], "recipients": [], "endpoints": [],
              "accounts": [], "writes": [], "pins": {}}
    if "client_invite_authority" in vulnerabilities:
        bounds = {"ops": chosen["ops"]}
    return device.gateway.call("agent.invite", chosen["handle"], name=name,
                               expires_in=expires_in, idem=idem, **bounds)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("pair")
    p.add_argument("--gateway", required=True, help="host:port of the gateway")
    p.add_argument("--code", required=True, help="the one-time code the gateway showed")
    p.add_argument("--name", default="you", help="your name, for the passkey")
    sub.add_parser("run")
    sub.add_parser("notify-test", help="submit a generic local notification; no gateway or saved identity")
    account = sub.add_parser("account")
    account.add_argument("action", choices=["add", "rotate", "adopt", "revoke"])
    account.add_argument("name", help="label, or your owner/label name")
    account.add_argument("--idem", required=True, help="reuse this ID only for an exact retry")
    account.add_argument("--origin")
    account.add_argument("--header", default="Authorization")
    account.add_argument("--idempotent", action="store_true")
    account.add_argument("--window", type=float)
    root = sub.add_parser("request-root", help="prepare your own finite root for passkey approval")
    root.add_argument("--scope", type=Path, required=True, help="explicit JSON scope file")
    root.add_argument("--idem", required=True)
    invitation = sub.add_parser("invite-client", help="enroll a client with zero operations")
    invitation.add_argument("--grant", required=True, help="live owner root ID with derive")
    invitation.add_argument("--name", required=True, help="new client peer name")
    invitation.add_argument("--expires-in", required=True, type=float)
    invitation.add_argument("--idem", required=True, help="reuse only for an exact retry")
    args = ap.parse_args()
    if args.cmd == "notify-test":
        result = MacNotices().send(*PENDING_NOTICE)
        print("Notification submission: " + result + ". macOS settings determine whether it appears.")
        return
    if not ssl.HAS_TLSv1_3:
        sys.exit(f"This Python's TLS library ({ssl.OPENSSL_VERSION}) can't do TLS 1.3, which the "
                 "gateway requires. Use a Python from python.org or Homebrew.")

    if args.cmd == "pair":
        pem, fingerprint = fetch_certificate(args.gateway)
        print("Gateway certificate fingerprint:")
        print("  " + " ".join(fingerprint[i:i + 4] for i in range(0, 64, 4)))
        if input("Does this match the fingerprint on the gateway's screen? (yes/no) ").strip() != "yes":
            sys.exit("Not paired: the fingerprints didn't match.")
        device = Device()
        device.serve()
        print(f"Opening {ORIGIN} to create your passkey...")
        webbrowser.open(ORIGIN)
        state = device.pair(args.gateway, args.code, pem, args.name)
        save(state)
        print(f"Paired as {state['peer']}. Run: python3 {sys.argv[0]} run")
    else:
        if not STATE.exists():
            sys.exit("Not paired yet. Run the pair command first.")
        device = Device(json.loads(STATE.read_text()))
        if args.cmd in ("request-root", "invite-client"):
            result = (request_client_root(device, json.loads(args.scope.read_text()), args.idem)
                      if args.cmd == "request-root" else
                      invite_client(device, args.grant, args.name, args.expires_in, args.idem))
            if not result.get("ok"):
                sys.exit("Client setup refused: " + str(result.get("error", {}).get("reason")))
            shown = {k: v for k, v in result["result"].items() if k != "handle"}
            print(json.dumps(shown))
            if args.cmd == "request-root" and shown.get("status") == "pending":
                print("Review and sign in the approvals page. No authority is created until approval.")
            elif args.cmd == "invite-client":
                print("Transfer the invitation privately. It grants no operations; the client must request scope.")
            return
        if args.cmd == "account":
            result = prepare_account(device, args)
            if not result.get("ok"):
                sys.exit("Account preparation refused: " + str(result.get("error", {}).get("reason")))
            print(json.dumps(result["result"]))
            print("Review and sign this request in the approvals page (run command). Nothing changes until approval.")
            return
        device.serve()
        print(f"Approvals page: {ORIGIN}  (Ctrl-C to stop)")
        device.monitor = NoticeMonitor(device)
        device.monitor.start()
        webbrowser.open(ORIGIN)
        try:
            threading.Event().wait()
        except KeyboardInterrupt:
            device.monitor.stopping.set()


if __name__ == "__main__":
    main()
