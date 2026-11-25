"""Web Push notices to a person's enrolled devices (D33-C2, step 49).

A device signed in to the portal may subscribe; the browser gives a push
service URL and its keys. When something new waits for the person (an
approval, a root request or an account change) or a recovery has started,
the service sends that device one of two fixed texts, encrypted for it
(RFC 8291, aes128gcm) and signed with the gateway's VAPID key (RFC 8292).
The push service learns that a push happened and when; never what it says.

- **Texts:** "something is waiting" or "a recovery is waiting", padded to one
  length. Never a name, an operation, an amount or a count.
- **How often:** at most one "waiting" notice per device every 2 minutes, never
  twice for the same items; a recovery notice when one starts, then every 6
  hours while it waits. At a restart, anything still waiting is notified once.
- **Where:** HTTPS only, port 443, to known push-service hosts; never an
  address, never a redirect. A lab may add hosts (and any port) in service.json.
- **Only delivery counts** (step 52, review I1): what a device has been told
  changes only when the push service accepts the notice. A failed notice stays
  due and is tried again a minute later, so a push service's outage delays a
  notice but never loses it.
- **Lifetime:** one subscription per device. It ends when its device is no
  longer active (revoked, retired, discarded), on a 404 or 410, or when the
  person switches it off. A failure retries three times and never touches
  authority. Sends are counted, not journaled; (un)subscribing is journaled.

No new dependency: the cryptography package does the ECDH, HKDF, AES-GCM and ECDSA.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import ssl
import struct
import threading
import time
from urllib.parse import urlparse

VULNERABILITIES = frozenset({
    "push_payload_details",  # a notice carries the waiting request's details
    "push_to_revoked_device",  # a device that is no longer active still gets notices
    "push_any_endpoint",  # a subscription may name any HTTPS URL (the gateway's requests go anywhere)
    "push_follows_redirects",  # the sender follows a push service's redirect
    "push_repeat",  # no rate limit or deduplication
    "push_marks_before_delivery",  # a notice counts as given before it's delivered: a failure loses it (review I1)
})

KNOWN_HOSTS = ("push.apple.com", "fcm.googleapis.com", "updates.push.services.mozilla.com",
               "notify.windows.com")  # each, or any subdomain of it
WAITING = {"title": "Purser", "body": "Something is waiting for you.", "kind": "waiting"}
RECOVERY = {"title": "Purser", "body": "A recovery is waiting. Open Purser.", "kind": "recovery"}
PADDED = 160  # every plaintext is padded to this many bytes
COALESCE_SECONDS = 120.0
RECOVERY_REPEAT_SECONDS = 6 * 3600.0
RETRY_AFTER_FAILURE_SECONDS = 60.0  # a notice that failed is due again after this, not every pass
TTL_SECONDS = 24 * 3600
ATTEMPTS = 3
VAPID_REF = "push:vapid"
ENDPOINT_LIMIT = 2048


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64url(text: str) -> bytes:
    if not isinstance(text, str) or len(text) > 4 * ENDPOINT_LIMIT:
        raise ValueError
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


# ---- where a push may go ----

def endpoint_allowed(endpoint, extra_hosts=(), vulns=()) -> bool:
    """A push service URL the gateway may send to (D33-C2(5))."""
    if not isinstance(endpoint, str) or len(endpoint) > ENDPOINT_LIMIT:
        return False
    try:
        url = urlparse(endpoint)
        port = url.port
    except ValueError:
        return False
    if url.scheme != "https" or not url.hostname or url.username or url.password or url.fragment:
        return False
    if "push_any_endpoint" in vulns:
        return True
    host = url.hostname.lower()
    if host in extra_hosts:  # a lab's own push service
        return True
    try:
        ipaddress.ip_address(host.strip("[]"))
        return False
    except ValueError:
        pass
    if port not in (None, 443):
        return False
    return any(host == h or host.endswith("." + h) for h in KNOWN_HOSTS)


# ---- RFC 8291 message encryption and RFC 8292 VAPID ----

def _hkdf(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()[:length]


def _raw_public(key) -> bytes:
    from cryptography.hazmat.primitives import serialization
    return key.public_key().public_bytes(serialization.Encoding.X962,
                                         serialization.PublicFormat.UncompressedPoint)


def valid_p256(point: bytes) -> bool:
    from cryptography.hazmat.primitives.asymmetric import ec
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)
        return len(point) == 65
    except (ValueError, TypeError):
        return False


def encrypt(plaintext: bytes, ua_public: bytes, auth_secret: bytes, *, salt: bytes | None = None,
            sender_key=None) -> bytes:
    """One aes128gcm record for the browser holding `ua_public` and `auth_secret` (RFC 8291)."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    sender_key = sender_key or ec.generate_private_key(ec.SECP256R1())
    salt = salt or os.urandom(16)
    peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ua_public)
    shared = sender_key.exchange(ec.ECDH(), peer)
    as_public = _raw_public(sender_key)
    ikm = _hkdf(auth_secret, shared, b"WebPush: info\x00" + ua_public + as_public, 32)
    cek = _hkdf(salt, ikm, b"Content-Encoding: aes128gcm\x00", 16)
    nonce = _hkdf(salt, ikm, b"Content-Encoding: nonce\x00", 12)
    body = AESGCM(cek).encrypt(nonce, plaintext + b"\x02", None)  # one record: the last
    return salt + struct.pack(">I", 4096) + bytes([len(as_public)]) + as_public + body


def vapid_header(private_key, endpoint: str, contact: str, now: float | None = None) -> str:
    """The Authorization header naming the gateway to the push service (RFC 8292)."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    url = urlparse(endpoint)
    audience = f"{url.scheme}://{url.netloc}"
    header = b64url(json.dumps({"typ": "JWT", "alg": "ES256"}, separators=(",", ":")).encode())
    claims = b64url(json.dumps({"aud": audience, "exp": int((now or time.time()) + 12 * 3600),
                                "sub": contact}, separators=(",", ":")).encode())
    signing_input = f"{header}.{claims}".encode()
    r, s = decode_dss_signature(private_key.sign(signing_input, ec.ECDSA(hashes.SHA256())))
    token = f"{header}.{claims}.{b64url(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"
    return f"vapid t={token}, k={b64url(_raw_public(private_key))}"


def notice_body(notice: dict) -> bytes:
    raw = json.dumps(notice, separators=(",", ":")).encode()
    if len(raw) > PADDED:
        raw = raw[:PADDED]
    return raw + b" " * (PADDED - len(raw))  # JSON tolerates trailing spaces


# ---- the gateway's VAPID key, kept in the Locker ----

def vapid_key(b):
    """The gateway's VAPID private key, made once (D33-C2(4)); None if the Locker is locked."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from .locker import Locked
    with b.lock:
        try:
            if b.locker.metadata(VAPID_REF) is None:
                key = ec.generate_private_key(ec.SECP256R1())
                with b._tx():
                    b.locker.rotate(VAPID_REF, {"d": format(key.private_numbers().private_value, "064x")})
                return key
            value = b.locker.read(VAPID_REF)
        except Locked:
            return None
    return ec.derive_private_key(int(value["d"], 16), ec.SECP256R1())


# ---- the sender ----

class Notifier:
    """Watches what waits for each subscribed person, and sends their devices notices."""

    def __init__(self, broker, portal, contact: str, *, extra_hosts=(), cafile=None, vulns=(),
                 now=time.monotonic, sleep=time.sleep):
        unknown = set(vulns) - VULNERABILITIES
        if unknown:
            raise ValueError(f"unknown push vulnerabilities: {sorted(unknown)}")
        self.b, self.portal, self.contact = broker, portal, contact
        self.extra_hosts = tuple(h.lower() for h in extra_hosts)
        self.vulns, self.now, self.sleep = frozenset(vulns), now, sleep
        self.tls = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
        self.key = vapid_key(broker)
        self.state: dict[str, dict] = {}  # device -> {"seen", "waiting_at", "recoveries", "recovery_at"}
        self.stats = {"sent": 0, "failed": 0, "dropped": 0}
        self.stopping = threading.Event()

    @property
    def available(self) -> bool:
        return self.key is not None

    def public_key(self) -> str | None:
        return b64url(_raw_public(self.key)) if self.key else None

    def allowed(self, endpoint) -> bool:
        return endpoint_allowed(endpoint, self.extra_hosts, self.vulns)

    # -- one pass --

    def tick(self) -> list[tuple[str, str]]:
        """Look once, send what's due. Returns (device, kind) for each notice sent."""
        if not self.available:
            return []
        sent = []
        live = "push_to_revoked_device" not in self.vulns
        for sub in self.b.push_subscriptions(drop_inactive=live):
            due = self._due(sub)
            if due is None:
                continue
            notice, delivered = due
            if "push_marks_before_delivery" in self.vulns:
                delivered()
            if self._send(sub, notice):
                delivered()  # only now has this device been told
                sent.append((sub["device"], notice["kind"]))
            else:
                self.state[sub["device"]]["retry_at"] = self.now() + RETRY_AFTER_FAILURE_SECONDS
        return sent

    def _due(self, sub):
        """The notice due for this device now, and what to record once it's delivered; or None.

        Nothing about what the device has been told changes here: a failed delivery
        leaves the same notice due (review I1)."""
        peer, device, now = sub["peer"], sub["device"], self.now()
        try:
            waiting = self.portal._pending(peer)
            recoveries = {r["recovery"] for r in self.b.device_list(peer)["recoveries"]}
        except Exception:  # a person or view gone mid-pass: nothing to say this time
            return None
        s = self.state.setdefault(device, {"seen": set(), "waiting_at": None, "recoveries": set(),
                                           "recovery_at": None, "retry_at": None})
        if s.get("retry_at") is not None and now < s["retry_at"]:
            return None  # the last notice failed; try again after a pause, not every pass
        repeat = "push_repeat" in self.vulns
        new_recovery = recoveries - s["recoveries"]
        if recoveries and (repeat or new_recovery or s["recovery_at"] is None
                           or now - s["recovery_at"] >= RECOVERY_REPEAT_SECONDS):
            def told_of_recovery():
                s["recoveries"], s["recovery_at"], s["retry_at"] = set(recoveries), now, None
            return dict(RECOVERY), told_of_recovery
        s["recoveries"] = recoveries & s["recoveries"]  # forget recoveries that ended
        new = set(waiting) - s["seen"]
        s["seen"] &= set(waiting)  # forget what no longer waits
        if not waiting or not (new or repeat):
            return None
        if not repeat and s["waiting_at"] is not None and now - s["waiting_at"] < COALESCE_SECONDS:
            return None  # its items stay unseen, for the next allowed notice
        notice = dict(WAITING)
        if "push_payload_details" in self.vulns:
            item = waiting[sorted(new or waiting)[-1]]
            notice["body"] = f"{item.get('op')} asked by {' > '.join(item.get('requested_by') or [])}"

        def told_of_waiting():
            s["seen"] |= set(waiting)
            s["waiting_at"], s["retry_at"] = now, None
        return notice, told_of_waiting

    def _send(self, sub, notice) -> bool:
        body = encrypt(notice_body(notice), sub["p256dh"], sub["auth"])
        endpoint = sub["endpoint"]
        headers = {"Content-Encoding": "aes128gcm", "Content-Type": "application/octet-stream",
                   "TTL": str(TTL_SECONDS), "Urgency": "high" if notice["kind"] == "recovery" else "normal",
                   "Authorization": vapid_header(self.key, endpoint, self.contact)}
        delay = 0.5
        for attempt in range(ATTEMPTS):
            status, location = self._post(endpoint, body, headers)
            if status in (301, 302, 303, 307, 308) and location and "push_follows_redirects" in self.vulns:
                status, location = self._post(location, body, headers)
            if status is not None and 200 <= status < 300:
                self.stats["sent"] += 1
                return True
            if status in (404, 410):
                self.b.push_drop(sub["device"], endpoint, why=f"push service answered {status}")
                self.stats["dropped"] += 1
                return False
            if status is not None and status < 500 and status != 429:
                break  # a refusal that a retry won't change (including a redirect)
            if attempt + 1 < ATTEMPTS:
                self.sleep(delay)
                delay *= 2
        self.stats["failed"] += 1
        return False

    def _post(self, endpoint, body, headers):
        """One POST, never following a redirect. (status or None, Location)."""
        if not isinstance(endpoint, str):
            return None, None
        url = urlparse(endpoint)
        if url.scheme != "https" or not url.hostname:
            return None, None
        path = (url.path or "/") + (f"?{url.query}" if url.query else "")
        try:
            conn = http.client.HTTPSConnection(url.hostname, url.port or 443, context=self.tls, timeout=10)
            try:
                conn.request("POST", path, body=body, headers=headers)
                r = conn.getresponse()
                r.read(65536)
                return r.status, r.getheader("Location")
            finally:
                conn.close()
        except (OSError, ssl.SSLError, http.client.HTTPException):
            return None, None

    # -- running --

    def run(self, interval: float) -> None:
        while not self.stopping.is_set():
            try:
                self.tick()
            except Exception:  # one bad pass never ends the loop
                self.stats["failed"] += 1
            if self.stopping.wait(interval):
                return

    def start(self, interval: float) -> "Notifier":
        threading.Thread(target=self.run, args=(interval,), daemon=True).start()
        return self

    def stop(self) -> None:
        self.stopping.set()
