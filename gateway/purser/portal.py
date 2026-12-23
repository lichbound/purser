"""The Purser portal (D33, step 47): a person's own view, from a phone or any browser.

The service serves it over HTTPS at a real host name (a Tailscale name, D33(2)),
configured in `service.json`:

    "portal": {"origin": "https://gateway.tail1234.ts.net:8755",
               "cert": "/path/cert.pem", "key": "/path/key.pem",
               "listen": "0.0.0.0", "port": 8755}

`listen` and `port` are optional (all interfaces; the origin's port). The
certificate is reread when its file changes, so a renewed `tailscale cert`
needs no restart.

**Sign-in is a passkey bound to this origin** (D33(5)): the page asks the
browser for any discoverable passkey on the portal's relying party, with user
verification, over a single-use random challenge. The gateway accepts it only
from an active passkey device enrolled for exactly this relying party and
origin. A passkey the device helper made on localhost doesn't count. Every
failure gets the same answer and none is journaled (D32-C1); a success is.

**A session** is a random bearer token held in the page's `sessionStorage`
and sent as `Authorization: Bearer`. No cookie is used. The gateway keeps only
the token's hash, in memory: it ends after 15 minutes idle or 8 hours in all,
at sign-out, at a restart, and at once when its device is revoked or retired
(rechecked on every request).

**Adding a phone** (D33-C1, step 48): an enrolled device's signed `pair` action
(from the helper, or "Add a device" here, step 55) opens a window and shows
`https://<portal>/#enroll=<code>` as a QR code; the code is in the fragment,
which a browser never sends. The phone's page creates a discoverable passkey on
this origin and sends it with the code. The gateway checks the creation, uses
the code up, and adds the device: **pending** under a person's own device's
window, until they sign `confirm_device` on an enrolled device that shows the
same key fingerprint the phone shows. A **first key** (the operator's
`person add`, D35(3)) is pending until the operator confirms that fingerprint;
a recovery past its wait enrolls at once.

**Getting started** (step 55): `/api/start` is the person's own checklist.

**Notices** (D33-C2, step 49): a signed-in device may subscribe to Web Push
(`purser/push.py`); the service then tells it, in fixed generic words, that
something waits. The service worker at `/sw.js` holds no session.

**Deciding and acting** (D33-C3, step 50): Approve or Decline on anything
waiting, and the person's own actions (revoke a root grant, a device or a
share; cancel a recovery; confirm a pending device; stop everything). Each
needs a fresh user-verified signature from the session's own device's
passkey over the same message the device helper signs; the gateway's own
checks then run as for any decision. A session alone never decides.

**Otherwise the portal only reads** (D33(1); deciding comes in step 50):
what waits for the person, their root grants (never a handle), accounts,
documents and shares, and devices. Every view is the signed-in person's own;
no request names a person. The page itself carries no data. Each request
must name the portal's own Host; each POST must carry the portal's exact
Origin and `X-Purser-Portal: 1`. The Content Security Policy allows only
the portal's own script and style, and the page builds every string as text.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import http.server
import json
import os
import secrets
import socket
import ssl
import threading
import time
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import display as display_text
from .broker import Denied
from .remote import account_message, approval_message, person_message, root_message
from .broker_server import Refused as PairingRefused
from .webauthn import check_registration

ASSETS = Path(__file__).resolve().parent / "portal_assets"
FILES = {"/": ("index.html", "text/html; charset=utf-8"),
         "/app.js": ("app.js", "text/javascript; charset=utf-8"),
         "/style.css": ("style.css", "text/css; charset=utf-8"),
         "/manifest.webmanifest": ("manifest.webmanifest", "application/manifest+json"),
         "/icon.svg": ("icon.svg", "image/svg+xml"),
         "/sw.js": ("sw.js", "text/javascript; charset=utf-8")}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
       "img-src 'self'; manifest-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; "
       "frame-ancestors 'none'")
SIGNIN_PREFIX = b"purser-portal-signin-v1\n"
ENROLL_PREFIX = b"purser-portal-enroll-v1\n"
LABEL_LIMIT = 40

IDLE_SECONDS = 15 * 60
SESSION_SECONDS = 8 * 3600
CHALLENGE_SECONDS = 120
MAX_CHALLENGES = 256  # outstanding sign-in challenges; the oldest goes first
MAX_SESSIONS = 256
MAX_CONNECTIONS = 64
READ_TIMEOUT = 15.0
BODY_LIMIT = 8192

# Vulnerable controls, for tests only: each removes one protection.
VULNERABILITIES = frozenset({
    "portal_any_host",  # any Host header is accepted (DNS rebinding reaches the portal)
    "portal_no_origin_check",  # a POST is taken without its Origin or header (CSRF)
    "portal_any_origin",  # sign-in takes a passkey enrolled for another origin (the helper's localhost)
    "portal_no_session",  # data is served without a session, for the person a query names
    "portal_other_persons_view",  # a view takes `?person=` over the session's person
    "portal_reusable_challenge",  # a sign-in challenge is not used up (a captured assertion replays)
    "portal_session_outlives_device",  # a session continues after its device is revoked
    "portal_shows_handles",  # the grants view includes each grant's handle
    "portal_no_idle_timeout",  # a session never ends while unused
    "enroll_unchecked_create",  # a new passkey is added without checking its creation (D33-C1)
    "portal_any_device_signs",  # another device's signature counts in this session (D33-C3)
    "portal_truncated_display",  # long text is shortened on the page while the signature binds all of it
    "portal_pair_unsigned",  # "Add a device" opens a pairing window on a session alone, unsigned (D35, step 55)
})
ACTIONS = {"revoke_root", "revoke_device", "revoke_share", "cancel_recovery", "confirm_device", "revoke_all_roots",
           "pair", "invite_agent"}
DISPLAY_SHORT = 300  # what the truncating vulnerable build shows

GET_VIEWS = {"/api/me", "/api/pending", "/api/approval", "/api/grants", "/api/accounts",
             "/api/objects", "/api/devices", "/api/push", "/api/start", "/api/agents"}
SESSION_POSTS = {"/api/push/subscribe", "/api/push/unsubscribe", "/api/decide/begin", "/api/decide/finish",
                 "/api/action/begin", "/api/action/finish"}
POSTS = {"/api/signin/begin", "/api/signin/finish", "/api/signout", "/api/enroll/begin",
         "/api/enroll/finish"} | SESSION_POSTS


class ConfigError(ValueError):
    pass


def settings(value) -> dict | None:
    """Check the `portal` entry of service.json. None: no portal."""
    if value is None:
        return None
    optional = {"listen", "port", "push_hosts", "push_ca", "push_interval", "push_contact"}
    if not isinstance(value, dict) or not {"origin", "cert", "key"} <= set(value) <= {"origin", "cert", "key"} | optional:
        raise ConfigError(f"portal: origin, cert and key, and optionally {sorted(optional)}")
    origin = value["origin"]
    url = urlparse(origin) if isinstance(origin, str) else None
    if (url is None or url.scheme != "https" or not url.hostname or url.path or url.query
            or url.fragment or url.username or url.password or origin != origin.lower().rstrip("/")
            or _is_address(url.hostname)):
        raise ConfigError("portal origin: https://host[:port], lower case, a name not an address")
    try:
        origin_port = url.port or 443
    except ValueError:
        raise ConfigError("portal origin: bad port") from None
    port = value.get("port", origin_port)
    listen = value.get("listen", "0.0.0.0")
    if type(port) is not int or not 0 <= port <= 65535 or not isinstance(listen, str):
        raise ConfigError("portal listen/port")
    if not all(isinstance(value[k], str) and value[k] for k in ("cert", "key")):
        raise ConfigError("portal cert and key are file paths")
    hosts = value.get("push_hosts", [])  # a lab's own push service only (D33-C2(5))
    if not isinstance(hosts, list) or not all(isinstance(h, str) and h and h == h.lower() for h in hosts):
        raise ConfigError("portal push_hosts: a list of lower-case host names")
    interval = value.get("push_interval", 5.0)
    if type(interval) not in (int, float) or not 0 < interval <= 3600:
        raise ConfigError("portal push_interval: seconds, more than 0")
    contact = value.get("push_contact", origin)
    if not isinstance(contact, str) or not contact.startswith(("https://", "mailto:")):
        raise ConfigError("portal push_contact: an https: or mailto: address")
    ca = value.get("push_ca")
    if ca is not None and not (isinstance(ca, str) and ca):
        raise ConfigError("portal push_ca: a file path")
    return {"origin": origin, "rp_id": url.hostname, "host": url.netloc,
            "cert": str(Path(value["cert"]).expanduser()), "key": str(Path(value["key"]).expanduser()),
            "listen": listen, "port": port, "push_hosts": hosts, "push_interval": float(interval),
            "push_contact": contact, "push_ca": str(Path(ca).expanduser()) if ca else None}


def _is_address(host: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _unb64(value) -> bytes:
    if not isinstance(value, str) or len(value) > BODY_LIMIT:
        raise ValueError
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (binascii.Error, ValueError):
        raise ValueError from None


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _digest(token: str) -> bytes:
    return hashlib.sha256(token.encode()).digest()


class Portal:
    """The portal's HTTPS listener and its sessions, inside the service."""

    def __init__(self, broker, config: dict, vulns=(), now=time.monotonic, pairing=None, open_pairing=None,
                 agent_gateway=None, source_allowed=None):
        unknown = set(vulns) - VULNERABILITIES
        if unknown:
            raise ValueError(f"unknown portal vulnerabilities: {sorted(unknown)}")
        self.b, self.config, self.vulns, self.now = broker, config, frozenset(vulns), now
        self.pairing = pairing  # uses up a pairing code: its window, or raises (the service's)
        self.open_pairing = open_pairing  # (person, authority) -> a new window's code (the service's)
        self.agent_gateway = agent_gateway  # () -> the agent listener's host, port and pin (step 56)
        self.source_allowed = source_allowed  # address -> bool; None: any (D36(8))
        self.refused_sources = 0
        self.notifier = None  # the push sender, when the service runs one (D33-C2)
        self.actions: dict[str, dict] = {}  # nonce -> the action a session began, and for whom
        self._lock = threading.Lock()
        self.challenges: dict[str, tuple[bytes, float]] = {}  # id -> (challenge, issued)
        self.sessions: dict[bytes, dict] = {}  # sha256(token) -> session
        self._tls_stamp = None
        self._tls = None
        self._context()  # fail now, plainly, on a missing or bad certificate
        self.server = _Server((config["listen"], config["port"]), self)
        self.thread = None

    @property
    def port(self) -> int:
        return self.server.server_address[1]

    def start(self) -> "Portal":
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def _context(self) -> ssl.SSLContext:
        """The TLS context, rebuilt when the certificate or key file changes."""
        cert, key = self.config["cert"], self.config["key"]
        stamp = tuple(os.stat(p).st_mtime_ns for p in (cert, key))
        with self._lock:
            if stamp != self._tls_stamp:
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.minimum_version = ssl.TLSVersion.TLSv1_3
                tls.load_cert_chain(cert, key)
                self._tls, self._tls_stamp = tls, stamp
            return self._tls

    def tls(self) -> ssl.SSLContext:
        try:
            return self._context()
        except (OSError, ssl.SSLError):
            return self._tls  # a renewal half-written: keep the last good one

    # ---- sign-in ----

    def begin(self, kind: str = "signin") -> dict:
        """A single-use challenge, for signing in or for creating a passkey; never both."""
        nonce = secrets.token_bytes(32)
        cid = _b64url(nonce)
        challenge = hashlib.sha256((SIGNIN_PREFIX if kind == "signin" else ENROLL_PREFIX) + nonce).digest()
        with self._lock:
            self._expire()
            while len(self.challenges) >= MAX_CHALLENGES:
                self.challenges.pop(next(iter(self.challenges)))
            self.challenges[cid] = (challenge, self.now(), kind)
        reply = {"id": cid, "challenge": _b64url(challenge), "rp_id": self.config["rp_id"],
                 "expires_in": CHALLENGE_SECONDS}
        if kind == "enroll":
            reply["user_id"] = _b64url(secrets.token_bytes(16))
        return reply

    def _take_challenge(self, cid, kind: str) -> bytes | None:
        if not isinstance(cid, str):
            return None
        with self._lock:
            self._expire()
            entry = (self.challenges.get(cid) if "portal_reusable_challenge" in self.vulns
                     else self.challenges.pop(cid, None))  # used up even if what follows fails
        return entry[0] if entry is not None and entry[2] == kind else None

    def _expire(self) -> None:
        now = self.now()
        for cid in [c for c, (_, at, _) in self.challenges.items() if now - at > CHALLENGE_SECONDS]:
            del self.challenges[cid]
        for key in [k for k, s in self.sessions.items() if self._ended(s, now)]:
            del self.sessions[key]

    def _ended(self, s: dict, now: float) -> bool:
        if now - s["started"] > SESSION_SECONDS:
            return True
        return now - s["used"] > IDLE_SECONDS and "portal_no_idle_timeout" not in self.vulns

    def finish(self, body: dict) -> dict | None:
        """A signed-in session's token, or None. Every failure is the same."""
        try:
            cid = body["id"]
            passkey = {k: _unb64(body[k]) for k in ("client_data_json", "authenticator_data", "signature")}
            credential_id = body["credential_id"]
        except (KeyError, TypeError, ValueError):
            return None
        if not isinstance(credential_id, str) or len(credential_id) > 512:
            return None
        challenge = self._take_challenge(cid, "signin")
        if challenge is None:
            return None
        any_origin = "portal_any_origin" in self.vulns
        found = self.b.portal_signin(credential_id, challenge, passkey,
                                     rp_id=None if any_origin else self.config["rp_id"],
                                     origin=None if any_origin else self.config["origin"])
        if found is None:
            return None
        token = secrets.token_urlsafe(32)
        now = self.now()
        with self._lock:
            while len(self.sessions) >= MAX_SESSIONS:
                self.sessions.pop(next(iter(self.sessions)))
            self.sessions[_digest(token)] = {"peer": found[0], "device": found[1],
                                             "started": now, "used": now}
        return {"token": token, "person": found[0], "device": found[1],
                "idle_seconds": IDLE_SECONDS}

    def enroll(self, body: dict) -> tuple[int, dict]:
        """Add a phone's new passkey with a pairing code. (HTTP status, answer)."""
        try:
            cid, code, credential_id = body["id"], body["code"], body["credential_id"]
            client_data_json = _unb64(body["client_data_json"])
            authenticator_data = _unb64(body["authenticator_data"])
            raw_id = _unb64(credential_id)
            label = body.get("label", "")
        except (KeyError, TypeError, ValueError):
            return 400, {"error": "malformed"}
        if (not isinstance(code, str) or not isinstance(credential_id, str)
                or not 0 < len(credential_id) <= 512 or not isinstance(label, str)):
            return 400, {"error": "malformed"}
        label = " ".join(label.split())
        if len(label) > LABEL_LIMIT or not label.isprintable():
            return 400, {"error": "label"}
        challenge = self._take_challenge(cid, "enroll")
        if challenge is None:
            return 400, {"error": "passkey"}
        spki = check_registration(self.config["rp_id"], self.config["origin"], challenge,
                                  client_data_json, authenticator_data, raw_id,
                                  check="enroll_unchecked_create" not in self.vulns)
        if not isinstance(spki, bytes):
            return 400, {"error": "passkey"}
        if self.pairing is None:
            return 400, {"error": "code"}
        try:  # only now, with everything else checked, is the code used up
            window = self.pairing(code)
        except PairingRefused:  # no window, expired, or a wrong code
            return 400, {"error": "code"}
        try:
            # A first key made here waits for the operator's yes to its fingerprint (D35(3)).
            device = self.b.register_human_passkey(window["peer"], spki, credential_id,
                                                   self.config["rp_id"], self.config["origin"],
                                                   None, window["authority"], operator_confirms=True)
        except Denied:  # e.g. the device that opened the window was revoked meanwhile
            return 400, {"error": "refused"}
        status = self.b.device_status(device)
        if label and status["status"] == "pending":
            self.b.label_pending(device, label)
        reply = {"person": window["peer"], "device": device, "status": status["status"],
                 "fingerprint": status["fingerprint"]}
        if status["status"] == "pending":
            reply["confirm_by"] = "operator" if not window["authority"] else "you"
        return 200, reply

    def session(self, header: str) -> dict | None:
        scheme, _, token = header.partition(" ")
        if scheme != "Bearer" or not token:
            return None
        now = self.now()
        with self._lock:
            s = self.sessions.get(_digest(token))
            if s is None or self._ended(s, now):
                self.sessions.pop(_digest(token), None)
                return None
            s["used"] = now
        if ("portal_session_outlives_device" not in self.vulns
                and not self.b.portal_device_live(s["peer"], s["device"])):
            with self._lock:
                self.sessions.pop(_digest(token), None)
            return None
        return s

    def sessions_view(self, with_hashes: bool = False) -> list[dict]:
        """Live sessions for the operator (D33-C4): who and which device, never a token or its hash."""
        now = self.now()
        with self._lock:
            self._expire()
            return [{"person": s["peer"], "device": s["device"], "signed_in_for": round(now - s["started"], 1),
                     "idle": round(now - s["used"], 1), **({"token_sha256": k.hex()} if with_hashes else {})}
                    for k, s in self.sessions.items()]

    def sign_out_all(self, person: str | None = None) -> int:
        """The operator's stop (D33-C4): end every session, or one person's. Returns how many."""
        with self._lock:
            doomed = [k for k, s in self.sessions.items() if person is None or s["peer"] == person]
            for k in doomed:
                del self.sessions[k]
        return len(doomed)

    def sign_out(self, header: str) -> None:
        _, _, token = header.partition(" ")
        with self._lock:
            self.sessions.pop(_digest(token), None)

    # ---- the person's own views (read-only) ----

    def view(self, path: str, peer: str, device: str, query: dict):
        b = self.b
        if path == "/api/me":
            notice = b.restore_notice()
            return {"person": peer, "device": device, "origin": self.config["origin"],
                    "credential_id": self.b.device_credential(device) if device else None,
                    **({"restore": notice} if notice else {})}
        if path == "/api/pending":
            return {"pending": [{k: v for k, v in p.items() if k != "handle"}
                                for p in self._pending(peer).values()]}
        if path == "/api/approval":
            return self._approval(peer, query.get("id", [""])[0])
        if path == "/api/grants":
            shown = "portal_shows_handles" in self.vulns
            return {"grants": [{k: v for k, v in g.items() if shown or k != "handle"}
                               for g in b.root_requests.mine(peer)["grants"]]}
        if path == "/api/accounts":
            return b.account_changes.mine(peer)
        if path == "/api/objects":
            return b.objects_mine(peer)
        if path == "/api/push":
            n = self.notifier
            return {"available": bool(n and n.available), "key": n.public_key() if n else None,
                    "subscribed": self.b.push_subscribed(device) if device else False}
        if path == "/api/start":
            return self.getting_started(peer, device)
        if path == "/api/agents":
            return b.agents_mine(peer)
        return b.device_list(peer, device)  # /api/devices

    def getting_started(self, peer: str, device: str | None) -> dict:
        """The signed-in person's own setup, as a checklist (D35, step 55). Read-only."""
        b = self.b
        devices = b.device_list(peer, device)["devices"]
        active = [d for d in devices if d["status"] == "active"]
        n = self.notifier
        env = b.root_requests.envelope(peer)
        accounts = b.account_changes.pending(peer)["pending"]
        items = [
            {"item": "devices", "done": len(active) >= 2, "active": len(active),
             "pending": sum(d["status"] == "pending" for d in devices)},
            {"item": "notices", "done": bool(device and b.push_subscribed(device)),
             "available": bool(n and n.available)},
            {"item": "envelope", "done": env is not None,
             "recipients": sorted(env[0]) if env else [], "endpoints": sorted(env[1]) if env else []},
            {"item": "accounts", "done": not accounts, "waiting": len(accounts)},
            {"item": "agent", "done": bool(b.agents_mine(peer)["grants"]), "available": True},  # step 56
        ]
        return {"person": peer, "items": items, "complete": all(i["done"] for i in items[:4])}

    def subscribe(self, s: dict, body: dict) -> tuple[int, dict]:
        """A signed-in device's push subscription: an allowed endpoint and valid keys (D33-C2)."""
        from .push import unb64url, valid_p256
        n = self.notifier
        if n is None or not n.available:
            return 409, {"error": "unavailable"}
        try:
            endpoint = body["endpoint"]
            p256dh, auth = unb64url(body["p256dh"]), unb64url(body["auth"])
        except (KeyError, TypeError, ValueError):
            return 400, {"error": "malformed"}
        if not n.allowed(endpoint):
            return 400, {"error": "endpoint"}
        if not valid_p256(p256dh) or len(auth) != 16:
            return 400, {"error": "keys"}
        try:
            self.b.push_subscribe(s["peer"], s["device"], endpoint, p256dh, auth)
        except Denied:
            return 400, {"error": "refused"}
        return 200, {"subscribed": True}

    def pending(self, peer: str) -> dict:
        return self._pending(peer)

    def _pending(self, peer: str) -> dict:
        """Everything waiting for this person, by ID; approvals keep their root's handle here only."""
        b = self.b
        out = {}
        for root in b.root_handles(peer):
            try:
                found = b.approval_pending(peer, root["handle"])
            except Denied:  # the root ended since it was listed
                continue
            for p in found:
                out.setdefault(p["approval"], {**p, "kind": "approval", "handle": root["handle"]})
        for p in b.root_requests.pending(peer)["pending"]:
            out[p["request"]] = {**p, "approval": p["request"], "kind": "root"}
        for p in b.account_changes.pending(peer)["pending"]:
            out[p["request"]] = {**p, "approval": p["request"], "kind": "account"}
        return out

    def _approval(self, peer: str, aid: str):
        item = self._pending(peer).get(aid)
        if item is None:
            return None  # unknown, someone else's, or no longer waiting: all the same
        try:
            if item["kind"] == "root":
                shown = self.b.root_requests.show(peer, aid)
            elif item["kind"] == "account":
                shown = self.b.account_changes.show(peer, aid)
            else:
                shown = self.b.approval_show(peer, item["handle"], aid)
        except Denied:
            return None
        text = shown["display"]
        if "portal_truncated_display" in self.vulns and len(text) > DISPLAY_SHORT:
            text = text[:DISPLAY_SHORT] + "..."
        return {"approval": aid, "kind": item["kind"], "op": item.get("op"),
                "requested_by": item.get("requested_by"), "expires_in": item.get("expires_in"),
                "status": shown.get("status"), "display": text}

    # ---- deciding and acting (D33-C3) ----

    def _shown(self, peer: str, aid) -> tuple[dict, dict] | None:
        """A waiting item and the gateway's record of it: kind, handle, fingerprint, display."""
        if not isinstance(aid, str):
            return None
        item = self._pending(peer).get(aid)
        if item is None:
            return None
        try:
            if item["kind"] == "root":
                shown = self.b.root_requests.show(peer, aid)
            elif item["kind"] == "account":
                shown = self.b.account_changes.show(peer, aid)
            else:
                shown = self.b.approval_show(peer, item["handle"], aid)
        except Denied:
            return None
        return item, shown

    @staticmethod
    def _decision_message(item, shown, aid, digest, approve) -> bytes:
        if item["kind"] == "root":
            return root_message(aid, shown["fingerprint"], digest, approve)
        if item["kind"] == "account":
            return account_message(aid, shown["fingerprint"], digest, approve)
        return approval_message(aid, shown["op"], shown["fingerprint"], digest, approve)

    def decide_begin(self, s: dict, body: dict) -> tuple[int, dict]:
        approve, found = body.get("approve"), self._shown(s["peer"], body.get("id"))
        if type(approve) is not bool:
            return 400, {"error": "malformed"}
        if found is None:
            return 404, {"error": "not_waiting"}
        item, shown = found
        text = shown["display"]
        digest = display_text.digest(text)
        if "portal_truncated_display" in self.vulns and len(text) > DISPLAY_SHORT:
            text = text[:DISPLAY_SHORT] + "..."
        message = self._decision_message(item, shown, body["id"], digest, approve)
        return 200, {"id": body["id"], "kind": item["kind"], "approve": approve, "display": text,
                     "display_sha256": digest, "challenge": _b64url(hashlib.sha256(message).digest()),
                     "credential_id": self.b.device_credential(s["device"])}

    def _passkey(self, body: dict) -> dict | None:
        try:
            return {k: _unb64(body[k]) for k in ("client_data_json", "authenticator_data", "signature")}
        except (KeyError, TypeError, ValueError):
            return None

    def decide_finish(self, s: dict, body: dict) -> tuple[int, dict]:
        peer, aid, approve, digest = s["peer"], body.get("id"), body.get("approve"), body.get("display_sha256")
        passkey = self._passkey(body)
        if type(approve) is not bool or not isinstance(digest, str) or passkey is None:
            return 400, {"error": "malformed"}
        found = self._shown(peer, aid)
        if found is None:
            return 404, {"error": "not_waiting"}
        item, shown = found
        message = self._decision_message(item, shown, aid, digest, approve)
        if ("portal_any_device_signs" not in self.vulns
                and not self.b.portal_device_signed(peer, s["device"], message, passkey)):
            return 400, {"error": "bad_signature"}
        try:
            if item["kind"] == "root":
                result = self.b.root_requests.decide(peer, aid, approve, digest, None, passkey)
            elif item["kind"] == "account":
                result = self.b.account_changes.decide(peer, aid, approve, digest, None, passkey)
            else:
                result = self.b.approval_decide(peer, item["handle"], aid, approve, None, digest, passkey)
        except Denied as d:
            return 400, {"error": d.reason}
        return 200, {"id": aid, "kind": item["kind"], "status": result.get("status")}

    def action_begin(self, s: dict, body: dict) -> tuple[int, dict]:
        action, target = body.get("action"), body.get("target", "")
        peer = s["peer"]
        if action not in ACTIONS or not isinstance(target, str):
            return 400, {"error": "malformed"}
        if action == "revoke_all_roots":
            target = self.b.all_roots_target(peer)  # exactly the roots live now, listed in the text
        if action == "pair" and "portal_pair_unsigned" in self.vulns:
            return 200, self._paired(peer, {"device": s["device"]})
        try:
            c = self.b.person_challenge(peer, action, target)
        except Denied as d:
            return 400, {"error": d.reason}
        with self._lock:
            while len(self.actions) >= MAX_CHALLENGES:
                self.actions.pop(next(iter(self.actions)))
            self.actions[c["nonce"]] = {"peer": peer, "device": s["device"], "action": action,
                                        "target": c["target"]}
        message = person_message(peer, c["nonce"], action, c["target"])
        return 200, {"nonce": c["nonce"], "action": action, "target": c["target"], "display": c["display"],
                     "challenge": _b64url(hashlib.sha256(message).digest()),
                     "credential_id": self.b.device_credential(s["device"])}

    def action_finish(self, s: dict, body: dict) -> tuple[int, dict]:
        passkey = self._passkey(body)
        nonce = body.get("nonce")
        if passkey is None or not isinstance(nonce, str):
            return 400, {"error": "malformed"}
        with self._lock:
            entry = self.actions.get(nonce)
            if entry is None or entry["device"] != s["device"]:
                return 404, {"error": "unknown_action"}
            del self.actions[nonce]
        message = person_message(entry["peer"], nonce, entry["action"], entry["target"])
        if ("portal_any_device_signs" not in self.vulns
                and not self.b.portal_device_signed(s["peer"], s["device"], message, passkey)):
            return 400, {"error": "bad_signature"}
        try:
            result = self.b.person_act(entry["peer"], nonce, None, passkey)
        except Denied as d:
            return 400, {"error": d.reason}
        if result["action"] == "pair":  # the device's signature allows a window (D33-C1)
            return 200, {**{k: v for k, v in result.items() if k != "authority"},
                         **self._paired(entry["peer"], result["authority"])}
        if result["action"] == "invite_agent":  # shown once, to the device that signed (step 56)
            return 200, {**result, "invitation": self._invitation(result["invitation"])}
        return 200, {k: v for k, v in result.items() if k != "authority"}

    def _invitation(self, invitation: dict) -> dict:
        """What the agent needs to enroll, in the shape `bosun signed --invitation` reads: the code,
        and the agent listener's address and certificate pin. The address names the portal's own
        host unless the listener is loopback-only or bound to one other address."""
        gw = self.agent_gateway() if self.agent_gateway else None
        if gw is None:
            return invitation
        host = gw["host"]
        if host in ("", "0.0.0.0", "::"):
            host = urlparse(self.config["origin"]).hostname
        address = f"[{host}]:{gw['port']}" if ":" in host else f"{host}:{gw['port']}"
        return {**invitation, "address": address, "gateway_port": gw["port"],
                "certificate_sha256": gw["certificate_sha256"]}

    def _paired(self, peer: str, authority: dict) -> dict:
        """A window for the person's next device: its link and QR code, and the code for the helper.
        What it adds waits for the person's confirmation on an enrolled device (D33-C1)."""
        from .qr import qr_matrix
        if self.open_pairing is None:
            return {"error": "unavailable"}
        window = self.open_pairing(peer, authority)
        link = f"{self.config['origin']}/#enroll={window['code']}"
        return {"code": window["code"], "expires_in": window["expires_in"], "link": link,
                "qr": qr_matrix(link), "certificate_sha256": window.get("certificate_sha256")}


class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, portal: Portal):
        self.portal = portal
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(address, _handler(portal))

    def process_request(self, request, client_address):
        if self.portal.source_allowed is not None and not self.portal.source_allowed(client_address[0]):
            self.portal.refused_sources += 1
            self.shutdown_request(request)  # not a private network: before any handshake
            return
        if not self.slots.acquire(blocking=False):  # over the limit: close before any handshake
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            request.settimeout(READ_TIMEOUT)
            try:  # the TLS handshake runs on the request's own thread, not the accept loop
                request = self.portal.tls().wrap_socket(request, server_side=True)
            except (OSError, ssl.SSLError):
                self.shutdown_request(request)
                return
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


def _handler(portal: Portal):
    vulns = portal.vulns

    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = "purser-portal"
        sys_version = ""
        timeout = READ_TIMEOUT

        def log_message(self, *args):
            pass

        def _send(self, status: int, body=b"", kind="text/plain; charset=utf-8"):
            if isinstance(body, (dict, list)):
                body, kind = json.dumps(body).encode(), "application/json"
            elif isinstance(body, str):
                body = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
            self.end_headers()
            self.wfile.write(body)

        def _host_ok(self) -> bool:
            return "portal_any_host" in vulns or self.headers.get("Host", "") == portal.config["host"]

        def do_GET(self):
            if not self._host_ok():
                return self._send(403, "Not here.")
            url = urlparse(self.path)
            if url.path in FILES:  # the page itself: no data in it, so no session needed
                name, kind = FILES[url.path]
                return self._send(200, (ASSETS / name).read_bytes(), kind)
            if url.path not in GET_VIEWS:
                return self._send(404, "Not found.")
            query = parse_qs(url.query)
            s = portal.session(self.headers.get("Authorization", ""))
            if s is None and "portal_no_session" in vulns and "person" in query:
                s = {"peer": query["person"][0], "device": None}
            if s is None:
                return self._send(401, {"error": "signed_out"})
            peer = s["peer"]
            if "portal_other_persons_view" in vulns and "person" in query:
                peer = query["person"][0]
            try:
                result = portal.view(url.path, peer, s["device"], query)
            except Denied:
                result = None
            if result is None:
                return self._send(404, {"error": "not_found"})
            return self._send(200, result)

        def _refuse(self):
            self.send_response(405)
            self.send_header("Allow", "GET, POST")
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _refuse

        def _same_origin(self) -> bool:
            if "portal_no_origin_check" in vulns:
                return True
            return (self.headers.get("X-Purser-Portal") == "1"
                    and self.headers.get("Origin") == portal.config["origin"])

        def do_POST(self):
            if not self._host_ok():
                return self._send(403, "Not here.")
            path = urlparse(self.path).path
            if path not in POSTS:
                return self._refuse()
            if not self._same_origin():
                return self._send(403, "Only the portal itself may ask.")
            s = None
            if path in SESSION_POSTS:
                s = portal.session(self.headers.get("Authorization", ""))
                if s is None:
                    return self._send(401, {"error": "signed_out"})
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return self._send(400, "A JSON object, please.")
            if not 0 <= length <= BODY_LIMIT:
                return self._send(413, "Too large.")
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
                if not isinstance(body, dict):
                    raise ValueError
            except (ValueError, UnicodeDecodeError):
                return self._send(400, "A JSON object, please.")
            if path == "/api/signin/begin":
                return self._send(200, portal.begin())
            if path == "/api/enroll/begin":
                return self._send(200, portal.begin("enroll"))
            if path == "/api/enroll/finish":
                return self._send(*portal.enroll(body))
            if path == "/api/push/subscribe":
                return self._send(*portal.subscribe(s, body))
            if path == "/api/push/unsubscribe":
                return self._send(200, {"unsubscribed": portal.b.push_unsubscribe(s["peer"], s["device"])})
            if path == "/api/decide/begin":
                return self._send(*portal.decide_begin(s, body))
            if path == "/api/decide/finish":
                return self._send(*portal.decide_finish(s, body))
            if path == "/api/action/begin":
                return self._send(*portal.action_begin(s, body))
            if path == "/api/action/finish":
                return self._send(*portal.action_finish(s, body))
            if path == "/api/signin/finish":
                result = portal.finish(body)
                if result is None:
                    return self._send(401, {"error": "signin_failed"})
                return self._send(200, result)
            portal.sign_out(self.headers.get("Authorization", ""))  # /api/signout
            return self._send(200, {"signed_out": True})

    return Handler
