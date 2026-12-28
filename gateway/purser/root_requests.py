"""D28: bounded requests for new authority, signed by the named person.

This is separate from effect approvals: no existing grant is widened. Issuance
creates an owner root and, for another client, a child sharing that root's pool.
"""
from contextlib import contextmanager
import functools
import base64
import hashlib
import json
import math
import secrets

from . import display, http_tool, mail, mounts
from . import operations as typed
from .remote import PEER_NAME, root_message

TTL = 300
MAX_SECONDS = 7 * 24 * 3600
OPS = frozenset({"read", "write", "send", "http", "derive"})
VULNERABILITIES = frozenset({
    "root_unsigned", "root_unbound_display", "root_wrong_person",
    "root_repeat_issue", "root_unchecked_caps", "root_skip_recheck",
    "root_open_status", "root_peer_unbound", "root_ignore_expiry",
    "root_nonatomic", "root_unsigned_revoke",
    "root_rebound_client",
    "root_raw_writes",  # display an omitted write scope as `null` (step 40)
    # D31(4): the per-person recipient/endpoint envelope (step 42)
    "envelope_unchecked",         # a signed root may name recipients/endpoints outside its person's envelope
    "envelope_skip_recheck",      # the envelope is checked at issuance only, never again at use
    "envelope_default_open",      # a person with no envelope may name any recipient or endpoint
    "envelope_public_patterns",   # a public-provider domain pattern is accepted without being named explicitly
    "envelope_subdomains",        # a domain pattern also matches its subdomains
    "envelope_widen_derive",      # a delegate may add a domain pattern its parent lacks
    "envelope_approval_unchecked",  # an approver may approve an effect outside their envelope
    "envelope_reconcile_unchecked",  # an HTTP reconciliation resend ignores the envelope (step 46)
    "envelope_operator_patterns",   # interim operator issuance accepts domain patterns
    "unlimited_root_requests",      # a client may keep any number of root requests pending (step 43)
    "typed_raw_alongside",          # a signed root may grant raw HTTP to an endpoint a typed operation covers
})
ENVELOPE_KEYS = frozenset({"recipients", "endpoints", "public_domains"})


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def envelopes(value, vulns=()):
    """D31(4): per-person recipient/endpoint envelopes, in canonical form.

    `recipients` holds addresses and domain patterns (`@example.com`). A pattern
    for a shared public provider must instead be named in `public_domains`, so
    nobody grants "everyone at gmail.com" by writing what looks like a home domain.
    """
    if not isinstance(value, dict):
        raise ValueError("envelopes must map each person to their envelope")
    result = {}
    for person, env in value.items():
        if (not isinstance(person, str) or not PEER_NAME.fullmatch(person)
                or not isinstance(env, dict) or set(env) - ENVELOPE_KEYS):
            raise ValueError("an envelope names a person and holds recipients, endpoints and public_domains")
        lists = {k: env.get(k, []) for k in ENVELOPE_KEYS}
        if any(not isinstance(v, list) or len(v) > 1000 or any(not isinstance(x, str) for x in v)
               for v in lists.values()):
            raise ValueError("envelope fields are lists of strings")
        try:
            recipients = {mail.normalize_entry(x) for x in lists["recipients"]}
            public = {mail.normalize_domain(x) for x in lists["public_domains"]}
            for endpoint in lists["endpoints"]:
                http_tool.parse_endpoint(endpoint)
        except (ValueError, http_tool.HttpError) as exc:
            raise ValueError(f"envelope for {person}: {exc}") from None
        named = sorted(e for e in recipients if mail.is_pattern(e) and e[1:] in mail.PUBLIC_PROVIDERS)
        if named and "envelope_public_patterns" not in vulns:
            raise ValueError(f"envelope for {person}: {named[0]} is a shared public provider; "
                             "name it under public_domains to allow everyone there")
        result[person] = {"recipients": sorted(recipients), "public_domains": sorted(public),
                          "endpoints": sorted(set(lists["endpoints"]))}
    return result


def limits(value, vulns=()):
    """No invented policy defaults: enabling requests requires explicit caps."""
    if value is None:
        return None
    if isinstance(value, dict) and "envelopes" in value:
        rest = {k: v for k, v in value.items() if k != "envelopes"}
        return {**limits(rest, vulns), "envelopes": envelopes(value["envelopes"], vulns)}
    if isinstance(value, dict) and "spend" in value:  # per-currency caps on signed spend pools (D32-C2)
        rest = {k: v for k, v in value.items() if k != "spend"}
        try:
            spend = typed.spend_pools(value["spend"])
        except typed.OpError:
            raise ValueError("spend caps map lowercase currencies to minor units") from None
        return {**limits(rest, vulns), "spend": spend}
    if (not isinstance(value, dict) or set(value) != {"ops", "max_seconds", "budgets"}
            or not isinstance(value["ops"], list) or any(not isinstance(op, str) for op in value["ops"])
            or not set(value["ops"]) <= OPS
            or not value["ops"] or type(value["max_seconds"]) not in (int, float)
            or not 0 < value["max_seconds"] <= MAX_SECONDS
            or not isinstance(value["budgets"], dict)
            or set(value["budgets"]) != set(value["ops"]) & {"send", "http"}
            or any(type(n) is not int or not 0 <= n <= 9223372036854775807
                   for n in value["budgets"].values())):
        raise ValueError("root_request_caps needs ops, positive max_seconds up to 604800, and a finite budget cap for each send/http operation")
    return json.loads(canonical(value))


def locked(fn):
    @functools.wraps(fn)
    def call(self, *args, **kwargs):
        with self.b.lock:
            return fn(self, *args, **kwargs)
    return call


class Requests:
    def __init__(self, broker):
        self.b = broker
        self.caps = None

    def deny(self, peer, reason="out_of_scope", code="denied"):
        self.b._deny(code, reason, peer=peer, op="root.request")

    def enabled(self, peer):
        if self.caps is None:
            self.deny(peer, "root_requests_disabled")

    def binding(self, peer):
        if self.b._is_person(peer):
            return "person"
        row = self.b.db.execute("SELECT key FROM sessions WHERE peer=?", (peer,)).fetchone()
        if row:
            return "session:" + hashlib.sha256(row[0]).hexdigest()
        return "local" if peer in self.b._peers else None

    def check_binding(self, value, peer):
        if (self.binding(value["requester"]) != value["binding"]
                and "root_rebound_client" not in self.b.vulns):
            self.deny(peer, "requester_changed")

    def scope(self, peer, person, given):
        allowed = {"ops", "objects", "recipients", "endpoints", "accounts", "writes",
                   "pins", "expires_in", "budget", "max_recipients", "max_reads", "operations", "spend", "creates"}
        if not isinstance(given, dict) or set(given) - allowed or not {"ops", "expires_in", "budget"} <= set(given):
            self.deny(peer, "schema", "malformed")
        result = {}
        for name in ("ops", "objects", "recipients", "endpoints", "accounts"):
            items = given.get(name, [])
            if (not isinstance(items, list) or len(items) > 200
                    or any(not isinstance(x, str) or not x or len(x) > 2048 for x in items)):
                self.deny(peer, "schema", "malformed")
            result[name] = sorted(set(items))
        seconds, budget = given["expires_in"], given["budget"]
        if (not result["ops"] or not set(result["ops"]) <= OPS
                or type(seconds) not in (int, float) or not math.isfinite(seconds)
                or not 0 < seconds <= MAX_SECONDS
                or type(budget) is not int or not 0 <= budget <= 9223372036854775807):
            self.deny(peer, "schema", "malformed")
        result.update(expires_in=seconds, budget=budget)
        cap = given.get("max_recipients")
        if cap is not None and (type(cap) is not int or not 1 <= cap <= 200):
            self.deny(peer, "schema", "malformed")
        result["max_recipients"] = cap
        try:  # optional (D32-C2); absent keeps the earlier fingerprint
            if "operations" in given:
                result["operations"] = typed.canonical_entries(given["operations"], self.b._origins_for)
            if "spend" in given:
                result["spend"] = typed.spend_pools(given["spend"])
        except typed.OpError:
            self.deny(peer, "schema", "malformed")
        if result.get("operations") and "http" not in result["ops"]:
            self.deny(peer, "schema", "malformed")
        if "max_reads" in given:  # optional (D32-C1); absent keeps the earlier fingerprint
            reads = given["max_reads"]
            if type(reads) is not int or not 0 <= reads <= 9223372036854775807:
                self.deny(peer, "schema", "malformed")
            result["max_reads"] = reads
        if "creates" in given:  # optional (D32-C5); absent keeps the earlier fingerprint
            c = given["creates"]
            if (not isinstance(c, dict) or set(c) != {"folder", "max"} or mounts.folder_mount(c["folder"]) is None
                    or type(c["max"]) is not int or not 1 <= c["max"] <= mounts.MAX_CREATES
                    or "write" not in result["ops"]):
                self.deny(peer, "schema", "malformed")
            result["creates"] = {"folder": c["folder"], "max": c["max"]}
        writes, pins = given.get("writes"), given.get("pins", {})
        if (writes is not None and (not isinstance(writes, list)
                or any(not isinstance(x, str) for x in writes) or not set(writes) <= set(result["objects"]))
                or not isinstance(pins, dict) or not set(pins) <= set(result["objects"])
                or any(type(n) is not int or n < 1 for n in pins.values())):
            self.deny(peer, "schema", "malformed")
        result["writes"] = None if writes is None else sorted(set(writes))
        result["pins"] = dict(sorted(pins.items()))
        try:
            result["recipients"] = sorted({mail.normalize_entry(x) for x in result["recipients"]})
            for endpoint in result["endpoints"]:
                http_tool.parse_endpoint(endpoint)
        except ValueError:
            self.deny(peer, "schema", "malformed")
        return result

    def check(self, peer, person, scope):
        self.enabled(peer)
        if "root_unchecked_caps" not in self.b.vulns:
            caps = limits(self.caps, self.b.vulns)
            if (not set(scope["ops"]) <= set(caps["ops"])
                    or scope["expires_in"] > caps["max_seconds"]
                    or any(scope["budget"] > caps["budgets"][op]
                           for op in set(scope["ops"]) & {"send", "http"})):
                self.deny(peer, "root_cap_exceeded")
        self.b._account_names(None, scope["accounts"], person, peer, "root.request")
        if self.basis(person, scope) is None:
            self.deny(peer)  # unknown, unowned or not shared: one answer (D31)
        if (scope.get("creates") and "create_unowned_folder" not in self.b.vulns
                and self.b.mounts.owner(mounts.folder_mount(scope["creates"]["folder"])) != person):
            self.deny(peer)  # new files belong to the folder's owner, so only they may allow them (D32-C5)
        typed_endpoints = [ep for e in scope.get("operations", [])
                           for ep in typed.DEFINITIONS[e["op"]].endpoints(e["origin"], e["limits"])]
        if "envelope_unchecked" not in self.b.vulns and self.outside(
                person, recipients=scope["recipients"], endpoints=list(scope["endpoints"]) + typed_endpoints):
            self.deny(peer)  # outside this person's envelope (D31(4))
        if "typed_raw_alongside" not in self.b.vulns and any(
                typed.occupies(ep, self.b._origins_for) for ep in scope["endpoints"]):
            self.deny(peer, "typed_operation_required")  # D32-C2(2): grant the typed operation instead
        if "root_unchecked_caps" not in self.b.vulns:
            spend_caps = limits(self.caps, self.b.vulns).get("spend", {})
            if any(amount > spend_caps.get(c, -1) for c, amount in scope.get("spend", {}).items()):
                self.deny(peer, "root_cap_exceeded")

    # ---- D31(4): the per-person envelope ----------------------------------------------

    def envelope(self, person):
        """(recipient entries, endpoints) this person's roots may name, or None for nothing."""
        caps = limits(self.caps, self.b.vulns)  # canonical, however the caps were set
        env = ((caps or {}).get("envelopes") or {}).get(person)
        if env is None:
            return None
        return (frozenset(env["recipients"]) | {"@" + d for d in env["public_domains"]},
                frozenset(env["endpoints"]))

    def outside(self, person, *, recipients=(), endpoints=(), request=None) -> bool:
        """Whether any recipient, endpoint or HTTP request lies outside the person's envelope."""
        if not recipients and not endpoints and request is None:
            return False
        env = self.envelope(person)
        if env is None:
            return "envelope_default_open" not in self.b.vulns  # no envelope: nothing (D31-C1)
        entries, allowed = env
        sub = "envelope_subdomains" in self.b.vulns
        return (any(not mail.covers(entries, r, sub) for r in recipients)
                or (bool(endpoints) and not http_tool.endpoints_within(allowed, frozenset(endpoints)))
                or (request is not None and not http_tool.in_scope(request, allowed)))

    def roots_outside(self) -> list[str]:
        """Active envelope-bound roots that name something their person's envelope no longer holds
        (`check`, after `envelope change`). Read-only; the caller holds the broker lock."""
        found = []
        for gid, person in self.b.db.execute("SELECT root, person FROM root_envelopes ORDER BY root").fetchall():
            grant = self.b._grant(gid)
            if self.b._lost_authority(grant) is not None:
                continue
            typed_endpoints = [ep for e in self.b._operations(grant)
                               for ep in typed.DEFINITIONS[e["op"]].endpoints(e["origin"], e["limits"])]
            if self.outside(person, recipients=sorted(grant.recipients),
                            endpoints=sorted(grant.endpoints) + typed_endpoints):
                found.append(f"{gid} ({person})")
        return found

    def bound(self, root_gid) -> bool:
        return self.b.db.execute("SELECT 1 FROM root_envelopes WHERE root=?", (root_gid,)).fetchone() is not None

    def lost(self, grant, *, recipients=(), request=None) -> str | None:
        """Why this effect now lies outside the envelope its root was signed under (D31-C1).

        Checked at every use. Roots from interim operator issuance, and roots
        signed before step 42, have no envelope binding and keep earlier rules.
        """
        if "envelope_skip_recheck" in self.b.vulns:
            return None
        root = self.b._chain(grant)[0]
        if not self.bound(root.gid):
            return None
        return "out_of_scope" if self.outside(root.holder, recipients=recipients, request=request) else None

    def basis(self, person, scope):
        return self.b.objects.scope_basis(person, scope, set(display.effective_writes(scope)))

    def row(self, peer, rid, *, person=False):
        row = self.b.db.execute("SELECT body FROM root_requests WHERE request=?",
                                (rid if isinstance(rid, str) else "",)).fetchone()
        value = json.loads(row[0]) if row else None
        field = "person" if person else "requester"
        allowed = value is not None and (value[field] == peer or (not person and value["person"] == peer))
        bypass = ("root_wrong_person" if person else "root_open_status") in self.b.vulns
        if value is None or not allowed and not bypass:
            self.deny(peer, "unknown_request")
        if not person and value["requester"] == peer:
            self.check_binding(value, peer)
        return value

    def pending_from(self, peer) -> int:
        """Requests from this client still awaiting a decision (D32-C1)."""
        now = self.b.clock.now()
        return sum(1 for (body,) in self.b.db.execute("SELECT body FROM root_requests WHERE requester=?", (peer,))
                   if (v := json.loads(body))["status"] == "pending" and v["expires_at"] > now)

    @locked
    def request(self, peer, person, scope, idem):
        self.enabled(peer)
        if not self.b._known_peer(peer):
            self.deny(peer)
        if (not isinstance(person, str) or not PEER_NAME.fullmatch(person)
                or not self.b._devices(person)):
            self.deny(peer)
        if not isinstance(idem, str) or not 1 <= len(idem) <= 200:
            self.deny(peer, "schema", "malformed")
        scope = self.scope(peer, person, scope)
        binding = self.binding(peer)
        fingerprint = hashlib.sha256(canonical([peer, binding, person, scope]).encode()).hexdigest()
        prior = self.b.db.execute("SELECT request FROM root_requests WHERE requester=? AND idem=?",
                                  (peer, idem)).fetchone()
        if prior:
            old = self.row(peer, prior[0])
            if old["fingerprint"] != fingerprint:
                self.deny(peer, "replay_mismatch", "conflict")
            return self._status(peer, prior[0])
        self.check(peer, person, scope)
        if (self.pending_from(peer) >= self.b.limits["pending_root_requests"]
                and "unlimited_root_requests" not in self.b.vulns):
            self.deny(peer, "too_many_pending", "unavailable")
        if not self.b.clock.certain:
            self.deny(peer, "clock_uncertain", "unavailable")
        if not self.b.journal.has_room():
            self.deny(peer, "journal_full", "unavailable")
        rid = "root-" + secrets.token_urlsafe(18)
        value = {"request": rid, "person": person, "requester": peer, "scope": scope,
                 "binding": binding,
                 "fingerprint": fingerprint, "expires_at": self.b.clock.now() + TTL,
                 "status": "pending"}
        value["display"] = display.root_request(rid, peer, person, scope, binding,
                                                raw_writes="root_raw_writes" in self.b.vulns)
        with self.b._tx():
            self.b.db.execute("INSERT INTO root_requests VALUES (?,?,?,?)",
                              (rid, peer, idem, canonical(value)))
            self.b.journal.record("root_requested", request=rid, requester=peer, person=person,
                                  scope=scope, fingerprint=fingerprint)
        return self._status(peer, rid)

    @locked
    def status(self, peer, rid):
        return self._status(peer, rid)

    def _status(self, peer, rid):
        value = self.row(peer, rid)
        result = {k: value[k] for k in ("request", "person", "requester", "status", "scope")}
        if value["status"] == "pending" and self.b.clock.now() >= value["expires_at"]:
            result["status"] = "expired"
        if value.get("grant") and (peer == value["requester"] or "root_peer_unbound" in self.b.vulns):
            grant = self.b._grant(value["grant"])
            result.update(handle=grant.token, grant=grant.gid, root=value["root"],
                          grant_status=self.b._lost_authority(grant) or "active")
        return result

    @locked
    def pending(self, peer):
        self.b._require_person(peer, "root.pending")
        return {"pending": [{"request": v["request"], "requested_by": [v["requester"]],
                             "op": "root.grant", "expires_in": v["expires_at"] - self.b.clock.now()}
                            for body, in self.b.db.execute("SELECT body FROM root_requests ORDER BY rowid")
                            if (v := json.loads(body))["person"] == peer and v["status"] == "pending"
                            and v["expires_at"] > self.b.clock.now()]}

    def withdraw(self, requester, person):
        """Inside a transaction: a removed agent's requests to this person stop waiting."""
        for rid, body in self.b.db.execute("SELECT request, body FROM root_requests WHERE requester=?",
                                           (requester,)).fetchall():
            value = json.loads(body)
            if value["person"] == person and value["status"] == "pending":
                self.b.db.execute("UPDATE root_requests SET body=? WHERE request=?",
                                  (canonical({**value, "status": "withdrawn"}), rid))

    @locked
    def first_access(self, peer, rid) -> str | None:
        """For a waiting request from an agent this person connected with a first access picked:
        "picked" if it asks for exactly that, "different" if it asks for something else before
        the person has signed anything for it, and otherwise None (step 66)."""
        value = self.row(peer, rid, person=True)
        session = self.b.db.execute("SELECT key FROM sessions WHERE peer=?", (value["requester"],)).fetchone()
        if session is None:
            return None
        found = self.b.db.execute("SELECT inviter, bounds FROM invites WHERE peer=? AND status='redeemed' AND redeemed_key=?",
                                  (value["requester"], hashlib.sha256(session[0]).hexdigest())).fetchone()
        picked = json.loads(found[1]).get("first_access") if found else None
        if picked is None or self.b._chain(self.b._grant(found[0]))[0].holder != peer:
            return None
        if value["scope"] == picked or "first_access_unmarked" in self.b.vulns:
            return "picked"
        signed = any(v["person"] == peer and v["status"] == "approved" and v["binding"] == value["binding"]
                     for (body,) in self.b.db.execute("SELECT body FROM root_requests WHERE requester=?",
                                                      (value["requester"],)) if (v := json.loads(body)))
        return None if signed else "different"

    @locked
    def first_access_choices(self, peer) -> dict:
        """What this person could pick for a new agent (step 66). Read-only; a request is still checked."""
        self.b._require_person(peer, "agent.choices")
        caps = limits(self.caps, self.b.vulns)
        if caps is None:
            return {"available": False}
        env = self.envelope(peer)
        mine = self.b.objects.mine(peer)
        level = {s["object"]: s["level"] for s in mine["received"]} | {o: "write" for o in mine["owned"]}
        return {"available": True, "ops": sorted(set(caps["ops"]) & {"read", "write", "send"}),
                "folders": self.b.mounts.folders(peer), "max_creates": mounts.MAX_CREATES,
                "max_seconds": caps["max_seconds"], "max_emails": caps["budgets"].get("send", 0),
                "recipients": sorted(env[0]) if env else [],
                "documents": [{"object": o, "level": level[o]} for o in sorted(level)],
                "mail_accounts": [a["name"] for a in self.b.accounts.views()
                                  if a["owner"] == peer and a["kind"] == "mail" and a["status"] == "available"]}

    @locked
    def show(self, peer, rid):
        self.b._require_person(peer, "root.show")
        value = self.row(peer, rid, person=True)
        result = {k: value[k] for k in ("request", "fingerprint", "display", "status")}
        if value["status"] == "pending" and self.b.clock.now() >= value["expires_at"]:
            result["status"] = "expired"
        return result

    @contextmanager
    def atomic(self):
        try:
            if "root_nonatomic" in self.b.vulns:
                yield
            else:
                with self.b._tx():
                    yield
        except BaseException:
            self.b.journal.bind(self.b.db)
            raise

    @locked
    def decide(self, peer, rid, approve, display_sha256, signature=None, passkey=None):
        self.b._require_person(peer, "root.decide")
        value = self.row(peer, rid, person=True)
        if type(approve) is not bool:
            self.deny(peer, "schema", "malformed")
        digest = display.digest(value["display"])
        if display_sha256 != digest and "root_unbound_display" not in self.b.vulns:
            self.deny(peer, "display_mismatch")
        message = root_message(rid, value["fingerprint"], display_sha256, approve)
        signer = self.b._verify_person(peer, message, signature, passkey)
        if signer is None and "root_unsigned" not in self.b.vulns:
            self.deny(peer, "bad_signature")
        if value["status"] != "pending" and "root_repeat_issue" not in self.b.vulns:
            self.deny(peer, "request_used")
        if self.b.clock.now() >= value["expires_at"] and "root_ignore_expiry" not in self.b.vulns:
            self.deny(peer, "request_expired")
        if not self.b.clock.certain:
            self.deny(peer, "clock_uncertain", "unavailable")
        if approve:
            self.check_binding(value, peer)
        if approve and "root_skip_recheck" not in self.b.vulns:
            self.check(peer, value["person"], value["scope"])
        if not self.b.journal.has_room(3):
            self.deny(peer, "journal_full", "unavailable")
        with self.atomic():
            value.update(status="approved" if approve else "declined", device=signer)
            value["proof"] = ({"signature": base64.b64encode(signature).decode()} if signature else
                              {"passkey": {k: base64.b64encode(v).decode() for k, v in (passkey or {}).items()}})
            if approve:
                self.issue(value)
            self.b.db.execute("UPDATE root_requests SET body=? WHERE request=?", (canonical(value), rid))
            self.b.journal.record("root_decided", request=rid, person=peer, device=signer,
                                  fingerprint=value["fingerprint"], display_sha256=display_sha256,
                                  status=value["status"], root=value.get("root"), grant=value.get("grant"))
        return {"status": value["status"], "request": rid}

    def issue(self, value):
        from .broker import Grant, _new_token
        scope = value["scope"]
        gid = self.b._next_gid()
        pool = "root-request:" + gid
        self.b._new_pool(pool, scope["budget"])
        ops = frozenset(scope["ops"])
        root = Grant(gid, _new_token(), value["person"], None, ops,
                     frozenset(scope["objects"]), frozenset(scope["recipients"]),
                     self.b.clock.now() + scope["expires_in"], (pool,),
                     max_recipients=scope["max_recipients"], endpoints=frozenset(scope["endpoints"]),
                     writes=None if scope["writes"] is None else frozenset(scope["writes"]),
                     pins=scope["pins"], accounts=frozenset(scope["accounts"]))
        self.b._insert_grant(root)
        self.b._new_read_pool(gid, (), scope.get("max_reads"))
        self.b._new_typed(gid, scope.get("operations", []), (), scope.get("spend", {}))
        self.b.objects.record_basis(gid, self.basis(value["person"], scope))
        creates = None
        if scope.get("creates"):
            creates = (scope["creates"]["folder"], "creates:" + gid)
            self.b._new_pool(creates[1], scope["creates"]["max"])
            self.b._new_creates(gid, creates)
        self.b.db.execute("INSERT INTO root_envelopes VALUES(?,?)", (gid, value["person"]))
        grant = root
        if value["requester"] != value["person"]:
            grant = self.b._insert_child(root, value["requester"], ops, root.objects, root.recipients,
                                         root.expires_at, None, root.max_recipients, root.endpoints,
                                         root.writes, root.pins, root.accounts,
                                         operations=scope.get("operations", []))
            self.b._new_creates(grant.gid, creates)  # the same folder, and one count for both
        value.update(root=root.gid, grant=grant.gid)

    @locked
    def mine(self, peer):
        self.b._require_person(peer, "root.mine")
        return {"grants": [{**g, "grant": self.b._grant_by_token(g["handle"]).gid}
                           for g in self.b._root_handles(peer)]}
