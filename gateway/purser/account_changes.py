"""Owner-signed account lifecycle changes; staged credentials stay encrypted."""
import base64
from contextlib import contextmanager
import hashlib
import json
import secrets

from . import accounts, display
from .root_requests import canonical, locked
from .remote import account_message
from .smtp import validate_config

TTL = 300
VULNERABILITIES = frozenset({
    "account_change_unsigned", "account_change_wrong_owner", "account_change_unbound_display",
    "account_change_stale", "account_change_reusable", "account_change_expiry",
    "account_change_unbound_cipher", "account_change_nonatomic", "account_change_open",
    "account_change_public_input", "account_change_early_install",
})


class Changes:
    def __init__(self, broker):
        self.b = broker
        self.enabled = False

    def deny(self, peer, reason="out_of_scope", code="denied"):
        self.b._deny(code, reason, peer=peer, op="account.change")

    def require_enabled(self, peer):
        if not self.enabled:
            self.deny(peer, "account_changes_disabled")

    def current(self, name):
        account = self.b.accounts.get(name)
        if account is None:
            return None
        row = self.b.db.execute("SELECT revision FROM account_revisions WHERE name=?", (name,)).fetchone()
        return {"account": dict(account.__dict__), "credential": self.b.locker.metadata(account.credential_ref),
                "revision": row[0] if row else 0}

    def normalize(self, peer, action, name, params, credential):
        account = self.b.accounts.get(name)
        if action == "add":
            if account is not None:
                self.deny(peer, "account_exists")
            if set(params) - {"kind", "config", "header", "idempotent", "window"}:
                self.deny(peer, "schema", "malformed")
            result = {"kind": params.get("kind", "http"), "config": params.get("config"),
                      "header": params.get("header"), "idempotent": params.get("idempotent", False),
                      "window": params.get("window")}
            if result["kind"] == "http":
                if not isinstance(result["config"], dict) or set(result["config"]) != {"origin"}:
                    self.deny(peer, "schema", "malformed")
                self.b.accounts.validate_http(result["config"]["origin"], result["header"], credential,
                                              result["idempotent"], result["window"])
            elif result["kind"] == "mail":
                if (not isinstance(credential, dict) or set(credential) != {"username", "password"}
                        or result["header"] is not None or result["idempotent"] or result["window"] is not None
                        or not isinstance(result["config"], dict)
                        or {"username", "password"} & set(result["config"])):
                    self.deny(peer, "schema", "malformed")
                cfg = validate_config({**result["config"], **credential})
                if "imap_host" not in cfg:
                    self.deny(peer, "mail_evidence_required")
                result["config"] = {k: v for k, v in cfg.items() if k not in credential}
            else:
                self.deny(peer, "schema", "malformed")
            return result
        if account is None:
            self.deny(peer)
        if action == "rotate":
            if set(params) - {"idempotent", "window"} or (params and account.kind != "http"):
                self.deny(peer, "schema", "malformed")
            result = {"idempotent": params.get("idempotent", account.idempotent),
                      "window": params.get("window", account.window)}
            if account.kind == "http":
                self.b.accounts.validate_http(account.config["origin"], account.header, credential,
                                              result["idempotent"], result["window"])
            elif (not isinstance(credential, dict) or set(credential) != {"username", "password"}
                  or not all(isinstance(x, str) and x for x in credential.values())):
                self.deny(peer, "schema", "malformed")
            return result
        if action not in {"revoke", "adopt"} or params or credential is not None:
            self.deny(peer, "schema", "malformed")
        return {}

    @locked
    def prepare_person(self, peer, action, name, params, credential, idem):
        self.b._require_person(peer, "account.prepare")
        if not isinstance(name, str) or name.split("/", 1)[0] != peer:
            self.deny(peer)
        return self.prepare("person:" + peer, peer, action, name, params, credential, idem)

    @locked
    def prepare_operator(self, action, name, params=None, credential=None, idem=None):
        owner = name.split("/", 1)[0] if isinstance(name, str) else ""
        return self.prepare("operator", owner, action, name, params or {}, credential,
                            idem if idem is not None else "operator-" + secrets.token_urlsafe(18))

    def prepare(self, source, owner, action, name, params, credential, idem):
        self.require_enabled(owner)
        if (not isinstance(name, str) or not accounts.NAME.fullmatch(name) or owner == "service"
                or not self.b._devices(owner)):
            self.deny(owner)
        if (not isinstance(params, dict) or not isinstance(idem, str) or not 1 <= len(idem) <= 200
                or action not in {"add", "rotate", "revoke", "adopt"}):
            self.deny(owner, "schema", "malformed")
        # Keyed input comparison permits exact retries without decrypting any
        # stored credential or publishing a password/API-key guessing oracle.
        raw_input = [owner, action, name, params, credential]
        input_mac = (self.b.locker.input_commitment(raw_input) if credential is not None
                     and "account_change_public_input" not in self.b.vulns else
                     hashlib.sha256(canonical(raw_input).encode()).hexdigest())
        prior = self.b.db.execute("SELECT request,body FROM account_changes WHERE requester=? AND idem=?",
                                  (source, idem)).fetchone()
        if prior:
            if json.loads(prior[1])["input_mac"] != input_mac:
                self.deny(owner, "replay_mismatch", "conflict")
            return self._status(owner, prior[0])
        try:
            normalized = self.normalize(owner, action, name, params, credential)
        except (ValueError, TypeError, KeyError):
            self.deny(owner, "schema", "malformed")
        if not self.b.clock.certain:
            self.deny(owner, "clock_uncertain", "unavailable")
        if not self.b.journal.has_room():
            self.deny(owner, "journal_full", "unavailable")
        base = self.current(name)
        ref = base["account"]["credential_ref"] if base else "account:" + name
        expected = self.b.locker.metadata(ref)
        if base is None and expected is not None:
            self.deny(owner, "credential_changed")
        cipher = None
        if credential is not None:
            cipher = self.b.locker.seal(ref, (expected["version"] if expected else 0) + 1, credential)
        request = "account-" + secrets.token_urlsafe(18)
        value = {"request": request, "owner": owner, "source": source, "action": action, "name": name,
                 "params": normalized, "base": base, "ref": ref, "expected": expected,
                 "input_mac": input_mac, "expires_at": self.b.clock.now() + TTL, "status": "pending",
                 "cipher_sha256": hashlib.sha256(cipher).hexdigest() if cipher is not None else None}
        value["fingerprint"] = hashlib.sha256(canonical(value).encode()).hexdigest()
        value["display"] = display.account_change(value)
        with self.b._tx():
            if cipher is not None and "account_change_early_install" in self.b.vulns:
                self.b.locker.install(ref, expected, cipher)
            self.b.db.execute("INSERT INTO account_changes VALUES(?,?,?,?,?,?)",
                              (request, owner, source, idem, canonical(value), cipher))
            self.b.journal.record("account_requested", request=request, owner=owner, source=source,
                                  action=action, account=name, fingerprint=value["fingerprint"])
        return self._status(owner, request)

    def row(self, peer, request, *, decision=False):
        row = self.b.db.execute("SELECT body,cipher FROM account_changes WHERE request=?",
                                (request if isinstance(request, str) else "",)).fetchone()
        value = json.loads(row[0]) if row else None
        if value is None or (value["owner"] != peer and (decision or "account_change_open" not in self.b.vulns)):
            self.deny(peer, "unknown_change")
        return value, row[1]

    def _status(self, peer, request):
        value, _ = self.row(peer, request)
        result = {k: value[k] for k in ("request", "owner", "name", "action", "status")}
        if value["status"] == "pending" and self.b.clock.now() >= value["expires_at"]:
            result["status"] = "expired"
        return result

    @locked
    def status(self, peer, request):
        self.b._require_person(peer, "account.status")
        return self._status(peer, request)

    @locked
    def pending(self, peer):
        self.b._require_person(peer, "account.pending")
        return {"pending": [{"request": v["request"], "op": "account." + v["action"],
                             "requested_by": [v["source"]], "expires_in": v["expires_at"] - self.b.clock.now()}
                            for body, in self.b.db.execute("SELECT body FROM account_changes ORDER BY rowid")
                            if (v := json.loads(body))["owner"] == peer and v["status"] == "pending"
                            and v["expires_at"] > self.b.clock.now()]}

    @locked
    def show(self, peer, request):
        self.b._require_person(peer, "account.show")
        value, _ = self.row(peer, request)
        return {**self._status(peer, request), **{k: value[k] for k in ("fingerprint", "display")}}

    @contextmanager
    def atomic(self):
        try:
            if "account_change_nonatomic" in self.b.vulns:
                yield
            else:
                with self.b._tx():
                    yield
        except BaseException:
            self.b.journal.bind(self.b.db)
            raise

    @locked
    def decide(self, peer, request, approve, display_sha256, signature=None, passkey=None):
        self.b._require_person(peer, "account.decide")
        if "account_change_wrong_owner" in self.b.vulns:
            row = self.b.db.execute("SELECT owner FROM account_changes WHERE request=?", (request,)).fetchone()
            value, cipher = self.row(row[0] if row else peer, request, decision=True)
        else:
            value, cipher = self.row(peer, request, decision=True)
        if type(approve) is not bool:
            self.deny(peer, "schema", "malformed")
        if (display_sha256 != display.digest(value["display"])
                and "account_change_unbound_display" not in self.b.vulns):
            self.deny(peer, "display_mismatch")
        signer = self.b._verify_person(peer, account_message(request, value["fingerprint"], display_sha256, approve),
                                       signature, passkey)
        if signer is None and "account_change_unsigned" not in self.b.vulns:
            self.deny(peer, "bad_signature")
        if value["status"] != "pending" and "account_change_reusable" not in self.b.vulns:
            self.deny(peer, "change_used")
        if self.b.clock.now() >= value["expires_at"] and "account_change_expiry" not in self.b.vulns:
            self.deny(peer, "change_expired")
        if not self.b.clock.certain:
            self.deny(peer, "clock_uncertain", "unavailable")
        if approve:
            if self.current(value["name"]) != value["base"] and "account_change_stale" not in self.b.vulns:
                self.deny(peer, "account_changed")
            digest = hashlib.sha256(cipher).hexdigest() if cipher is not None else None
            if digest != value["cipher_sha256"] and "account_change_unbound_cipher" not in self.b.vulns:
                self.deny(peer, "credential_changed")
        if not self.b.journal.has_room(3):
            self.deny(peer, "journal_full", "unavailable")
        with self.atomic():
            value.update(status="approved" if approve else "declined", device=signer)
            value["proof"] = ({"signature": base64.b64encode(signature).decode()} if signature else
                              {"passkey": {k: base64.b64encode(v).decode() for k, v in (passkey or {}).items()}})
            if approve:
                self.apply(value, cipher, peer, signer)
            self.b.db.execute("UPDATE account_changes SET body=? WHERE request=?", (canonical(value), request))
            self.b.journal.record("account_decided", request=request, owner=peer, device=signer,
                                  account=value["name"], action=value["action"], status=value["status"],
                                  fingerprint=value["fingerprint"], display_sha256=display_sha256)
        return {"request": request, "status": value["status"], "account": value["name"]}

    def apply(self, value, cipher, peer, signer):
        name, action, params = value["name"], value["action"], value["params"]
        if action in {"add", "rotate"}:
            self.b.locker.install(value["ref"], value["expected"], cipher)
        if action == "add":
            self.b.db.execute("INSERT INTO accounts VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (name, value["owner"], params["kind"], json.dumps(params["config"]), value["ref"],
                 params["header"], int(params["idempotent"]), params["window"], None, None, 0,
                 "person:" + peer, 0, 2 if params["kind"] == "mail" else 1))
        elif action == "rotate":
            account = self.b.accounts.get(name)
            self.b.db.execute("UPDATE accounts SET idempotent=?,idem_window=?,auth_schema=? WHERE name=?",
                              (int(params["idempotent"]), params["window"], 2 if account.kind == "mail" else 1, name))
        elif action == "revoke":
            self.b.locker.revoke(value["ref"])
        self.b.db.execute("UPDATE accounts SET actor=?,interim=0 WHERE name=?", ("person:" + peer, name))
        account = self.b.accounts.get(name)
        if action == "add" and account.kind == "mail":
            self.b._retire_legacy_mail(account, actor="person:" + peer, device=signer, request=value["request"])
        self.b.accounts.audit("account." + action, account, actor="person:" + peer,
                              device=signer, request=value["request"])

    @locked
    def mine(self, peer):
        self.b._require_person(peer, "account.mine")
        return {"accounts": [a for a in self.b.accounts.views() if a["owner"] == peer]}
