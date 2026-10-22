"""Account scope and operator records, independent of wire/client implementations."""
from dataclasses import dataclass
import hashlib
import json
import re

from . import http_tool
from .remote import PEER_NAME

MAX_POOL = 9223372036854775807
NAME = re.compile(r"[A-Za-z0-9_-]{1,64}/[A-Za-z0-9_.-]{1,80}\Z")
VULNERABILITIES = frozenset({"account_ignore_owner", "account_unnamed_person",
    "account_widen", "account_ignore_people", "account_ignore_endpoints",
    "account_ignore_ops", "account_unshared_budget", "account_skip_recheck",
    "account_unbound_fingerprint", "account_public_auth", "account_implicit_budget",
    "account_ambiguous_fallthrough", "legacy_config_silent"})


class OutOfScope(Exception):
    pass


def legacy_name(origin):
    return "service/legacy-http-" + hashlib.sha256(origin.encode()).hexdigest()[:20]


def legacy_policy(origin=None):
    return {"people": "everyone", "ops": ["http"] if origin else ["send"],
            "endpoints": [f"{m} {origin}/" for m in sorted(http_tool.METHODS)] if origin else []}


@dataclass(frozen=True)
class Account:
    name: str
    owner: str
    kind: str
    config: dict
    credential_ref: str
    header: str | None
    idempotent: bool
    window: float | None
    policy: dict | None
    pool: str | None
    legacy: bool
    actor: str
    interim: bool
    auth_schema: int

    @classmethod
    def from_row(cls, row):
        if row is None:
            return None
        n, o, k, c, r, h, i, w, p, pool, legacy, actor, interim, auth_schema = row
        return cls(n, o, k, json.loads(c), r, h, bool(i), w,
                   json.loads(p) if p else None, pool, bool(legacy), actor, bool(interim), auth_schema)


class Registry:
    def __init__(self, broker):
        self.b = broker
        self.db = broker.db

    def get(self, name):
        if not isinstance(name, str):
            return None
        return Account.from_row(self.db.execute("SELECT * FROM accounts WHERE name=?", (name,)).fetchone())

    def all(self):
        return [Account.from_row(r) for r in self.db.execute("SELECT * FROM accounts ORDER BY name")]

    def person(self, grant):
        return self.b._chain(grant)[0].holder

    def people(self, account, person):
        return ("account_ignore_people" in self.b.vulns or account.policy["people"] == "everyone"
                or person in account.policy["people"])

    def nameable(self, account, person):
        return (self.people(account, person) if account.owner == "service" else
                account.owner == person or "account_ignore_owner" in self.b.vulns)

    def names(self, parent, names, person):
        if names is None:
            names = parent.accounts if parent else ()
        if not isinstance(names, (list, tuple, set, frozenset)) or not all(isinstance(n, str) for n in names):
            raise OutOfScope()
        names = frozenset(names)
        if parent and not names <= parent.accounts and "account_widen" not in self.b.vulns:
            raise OutOfScope()
        if any((a := self.get(n)) is None or not self.nameable(a, person) for n in names):
            raise OutOfScope()
        return names

    def matches(self, account, kind, request):
        return account.kind == kind and (kind == "mail" or account.config["origin"] == request.origin)

    def eligible(self, account, grant, kind, request):
        if account is None or not self.matches(account, kind, request):
            return False
        person = self.person(grant)
        if account.owner != "service":
            return ((account.owner == person or "account_ignore_owner" in self.b.vulns)
                    and (account.name in grant.accounts or "account_unnamed_person" in self.b.vulns))
        op = "http" if kind == "http" else "send"
        return (self.people(account, person)
                and (op in account.policy["ops"] or "account_ignore_ops" in self.b.vulns)
                and (kind != "http" or "account_ignore_endpoints" in self.b.vulns
                     or http_tool.in_scope(request, frozenset(account.policy["endpoints"]))))

    def resolve(self, grant, kind, request, name=None):
        if name is not None:
            account = self.get(name)
            if self.eligible(account, grant, kind, request):
                return account
            raise OutOfScope()
        named = [a for n in grant.accounts if (a := self.get(n)) and self.matches(a, kind, request)]
        if len(named) > 1 and "account_ambiguous_fallthrough" not in self.b.vulns:
            raise OutOfScope()  # D30-C2: two named credentials are ambiguous, not a fallback.
        if len(named) == 1:
            if self.eligible(named[0], grant, kind, request):
                return named[0]
            raise OutOfScope()  # Never fall through around an explicitly bound account.
        services = [a for a in self.all() if a.owner == "service" and self.eligible(a, grant, kind, request)]
        if len(services) == 1:
            return services[0]
        raise OutOfScope()  # Ambiguous credentials are never chosen by insertion order.

    def guard(self, name, grant, kind, request, version=None):
        account = self.get(name)
        if not self.eligible(account, grant, kind, request):
            return "out_of_scope"
        try:
            self.b.locker.check(account.credential_ref, version)
        except Exception as exc:
            from .locker import Locked
            if isinstance(exc, Locked):
                return exc.reason
            raise
        return None

    @staticmethod
    def validate_policy(policy, kind, origin=None):
        if not isinstance(policy, dict) or set(policy) != {"people", "ops", "endpoints"}:
            raise ValueError("policy needs people, ops, endpoints")
        people, ops, endpoints = policy["people"], policy["ops"], policy["endpoints"]
        if people != "everyone" and (not isinstance(people, list) or not all(
                isinstance(p, str) and PEER_NAME.fullmatch(p) for p in people)):
            raise ValueError("policy people must be everyone or named people")
        if not isinstance(ops, list) or not set(ops) <= ({"http"} if kind == "http" else {"send"}):
            raise ValueError("policy operations must match account kind")
        if not isinstance(endpoints, list) or (kind == "mail" and endpoints):
            raise ValueError("mail policy has no HTTP endpoints")
        for endpoint in endpoints:
            e = http_tool.parse_endpoint(endpoint)
            if http_tool.parse_request(e.method, endpoint.split(" ", 1)[1], {}, b"").origin != origin:
                raise ValueError("policy endpoint belongs to another origin")
        return {"people": people if people == "everyone" else sorted(set(people)),
                "ops": sorted(set(ops)), "endpoints": sorted(set(endpoints))}

    @staticmethod
    def validate_http(origin, header, credential, idempotent, window):
        req = http_tool.parse_request("GET", origin + "/", {}, b"")
        if req.origin != origin or not isinstance(header, str) or not http_tool.HOST.fullmatch(header.lower()):
            raise ValueError("bad account origin or credential header")
        if not isinstance(credential, str) or not credential or not credential.isascii() or any(ord(c) < 32 for c in credential):
            raise ValueError("bad credential")
        if type(idempotent) is not bool or (window is not None and (not idempotent or type(window) not in (float, int) or not 0 < window < float('inf'))):
            raise ValueError("a window is positive seconds for an idempotent account")

    def add(self, name, kind, config, credential, *, header=None, idempotent=False,
            window=None, policy=None, budget=None, legacy=False, ref=None):
        if not isinstance(name, str) or not NAME.fullmatch(name) or kind not in {"http", "mail"}:
            raise ValueError("account needs owner/label and HTTP or mail kind")
        if self.get(name):
            raise ValueError("account already exists")
        owner = name.split("/")[0]
        if kind == "http":
            if not isinstance(config, dict) or set(config) != {"origin"}:
                raise ValueError("HTTP config needs origin")
            self.validate_http(config["origin"], header, credential, idempotent, window)
        if owner == "service":
            policy = self.validate_policy(policy, kind, config.get("origin"))
            if budget is None and "account_implicit_budget" in self.b.vulns:
                budget = MAX_POOL
            if type(budget) is not int or not 0 <= budget <= MAX_POOL:
                raise ValueError("service account requires an explicit finite budget")
        elif policy is not None or budget is not None:
            raise ValueError("person accounts use their grant budgets")
        pool = "account:" + name if owner == "service" else None
        if pool:
            self.b._new_pool(pool, budget)
        ref = ref or "account:" + name
        self.b.locker.rotate(ref, credential)
        self.db.execute("INSERT INTO accounts VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (name, owner, kind, json.dumps(config), ref, header, int(idempotent), window,
             json.dumps(policy) if policy else None, pool, int(legacy), "operator", int(owner != "service"),
             2 if kind == "mail" else 1))
        self.audit("account.add", self.get(name))
        return self.get(name)

    def audit(self, action, account, *, actor="operator", **origin):
        self.b.db.execute("INSERT INTO account_revisions VALUES(?,1) ON CONFLICT(name) "
                          "DO UPDATE SET revision=revision+1", (account.name,))
        account = self.get(account.name)
        meta = self.b.locker.metadata(account.credential_ref)
        pool = self.b.pool_or_none(account.pool) if account.pool else None
        self.b.journal.record("account", protected=True, action=action, account=account.name,
                              owner=account.owner, actor=actor, interim=account.interim, **origin,
                              config=account.config, policy=account.policy,
                              credential_version=meta["version"] if meta else None,
                              idempotent=account.idempotent, window=account.window,
                              budget=pool.limit if pool else None)

    def views(self):
        out = []
        for a in self.all():
            meta = self.b.locker.metadata(a.credential_ref)
            status = ("missing" if meta is None else "revoked" if meta["revoked"] else
                      "locked" if not self.b.locker.status()["available"] else "available")
            pool = self.b.pool_or_none(a.pool) if a.pool else None
            out.append({"name": a.name, "owner": a.owner, "kind": a.kind, "config": a.config,
                        "policy": a.policy, "pool": None if pool is None else
                        {"name": pool.pid, "limit": pool.limit, "reserved": pool.reserved, "spent": pool.spent},
                        "credential_version": meta["version"] if meta else None, "status": status,
                        "idempotent": a.idempotent, "window": a.window, "legacy": a.legacy,
                        "actor": a.actor, "interim": a.interim})
        return out
