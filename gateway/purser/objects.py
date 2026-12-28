"""D31: object owners, owner-signed shares, and the basis a signed root was issued under.

Ownership is the source of a person's authority over a document. A person-signed
root may cover an object only through that person's ownership or a live share,
recorded per object at issuance. Every later use rechecks that exact basis, so a
revoked share ends what relied on it and a new share never revives an old root.
Roots without recorded bases (interim operator issuance) keep the earlier rules.
"""
from __future__ import annotations

import json
import secrets

LEVELS = ("read", "write")  # ordered: write includes read
VULNERABILITIES = frozenset({
    "object_unowned_roots",       # a signed root may name objects its person neither owns nor was shared
    "object_share_any_grantor",   # anyone may share an object, owner or not
    "object_share_widen",         # a re-share may grant more than the share it came from
    "object_share_ignore_reshare",  # a share without re-share permission can be re-shared
    "object_share_no_cascade",    # a re-share outlives the share it came from
    "object_revoked_share_live",  # a revoked share still counts
    "object_skip_commit",         # basis checked at admission only, not again at commit
    "object_dynamic_basis",       # any current share counts, not the one the root was issued under
    "object_approval_unowned",    # an approval may cover an object outside the approver's basis
    "object_reassign",            # assigning owners overwrites an existing owner
    "object_leaky_denial",        # a not-owned object is refused differently from an unknown one
})


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def covers(level: str, needed: str) -> bool:
    return LEVELS.index(level) >= LEVELS.index(needed)


class Ownership:
    def __init__(self, broker):
        self.b = broker
        self.db = broker.db

    @property
    def vulns(self):
        return self.b.vulns

    # ---- owners --------------------------------------------------------------------

    def owner(self, oid) -> str | None:
        row = self.db.execute("SELECT owner FROM object_owners WHERE object=?", (oid,)).fetchone()
        return row[0] if row else None

    def assign(self, owner: str, objects=None, *, actor: str = "operator") -> list[str]:
        """Inside a transaction: give unowned objects an owner. Never reassigns."""
        if not isinstance(owner, str) or not self.b._is_person(owner):
            raise ValueError("an owner must be an enrolled person")
        if objects is None:
            chosen = [oid for oid in self.b.store.ids() if self.owner(oid) is None]
        else:
            if not isinstance(objects, (list, tuple)) or not all(isinstance(o, str) for o in objects):
                raise ValueError("objects must be a list of object IDs")
            chosen = sorted(set(objects))
            for oid in chosen:
                if oid not in self.b.store.ids():
                    raise ValueError(f"unknown object {oid}")
                if self.owner(oid) is not None and "object_reassign" not in self.vulns:
                    raise ValueError(f"object {oid} already has an owner")
        for oid in chosen:
            self.db.execute("INSERT OR REPLACE INTO object_owners VALUES(?,?,?,?)",
                            (oid, owner, actor, self.b.clock.now()))
            self.b.journal.record("object_owner", protected=True, object=oid, owner=owner, actor=actor)
        return chosen

    # ---- shares --------------------------------------------------------------------

    def share(self, sid) -> dict | None:
        row = self.db.execute("SELECT share, object, grantor, person, level, reshare, parent, revoked "
                              "FROM object_shares WHERE share=?", (sid if isinstance(sid, str) else "",)).fetchone()
        if row is None:
            return None
        keys = ("share", "object", "grantor", "person", "level", "reshare", "parent", "revoked")
        return {**dict(zip(keys, row)), "reshare": bool(row[5]), "revoked": bool(row[7])}

    def live(self, sid) -> bool:
        """A share counts while it and every share above it stand and its root grantor owns the object."""
        seen = set()
        while sid is not None:
            s = self.share(sid)
            if s is None or sid in seen:
                return False
            seen.add(sid)
            if s["revoked"] and "object_revoked_share_live" not in self.vulns:
                return False
            if s["parent"] is None:
                return self.owner(s["object"]) == s["grantor"]
            if "object_share_no_cascade" in self.vulns:
                return True
            parent = self.share(s["parent"])
            if (parent is None or parent["person"] != s["grantor"] or not parent["reshare"]
                    or not (covers(parent["level"], s["level"]) or "object_share_widen" in self.vulns)):
                return False
            sid = s["parent"]
        return False

    def _live_shares(self, person, oid, needed):
        rows = self.db.execute("SELECT share, level FROM object_shares WHERE person=? AND object=? "
                               "AND revoked=0 ORDER BY rowid", (person, oid)).fetchall()
        return [sid for sid, level in rows if covers(level, needed) and self.live(sid)]

    def access(self, person, oid, needed) -> tuple[bool, str | None]:
        """(allowed, basis): basis None for ownership, else the share relied on."""
        if self.owner(oid) == person:
            return True, None
        shares = self._live_shares(person, oid, needed)
        return (True, shares[0]) if shares else (False, None)

    def parse_spec(self, target):
        try:
            spec = json.loads(target)
        except (TypeError, ValueError):
            return None
        if (not isinstance(spec, dict) or set(spec) != {"object", "person", "level", "reshare"}
                or not isinstance(spec["object"], str) or not isinstance(spec["person"], str)
                or spec["level"] not in LEVELS or type(spec["reshare"]) is not bool):
            return None
        return spec

    def share_basis(self, peer, spec) -> tuple[bool, str | None]:
        """May `peer` grant this share, and from which share of their own (None: as owner)?"""
        oid = spec["object"]
        if oid not in self.b.store.ids():
            return False, None
        if "object_share_any_grantor" in self.vulns:
            return True, None
        if self.owner(oid) == peer:
            return True, None
        for sid in self._live_shares(peer, oid, "read"):
            s = self.share(sid)
            if ((s["reshare"] or "object_share_ignore_reshare" in self.vulns)
                    and (covers(s["level"], spec["level"]) or "object_share_widen" in self.vulns)):
                return True, sid
        return False, None

    def check_share_target(self, peer, target, op):
        spec = self.parse_spec(target)
        if spec is None:
            self.b._deny("malformed", "schema", peer=peer, op=op)
        if spec["person"] == peer or not self.b._is_person(spec["person"]):
            self.b._deny("denied", "unknown_person", peer=peer, op=op)
        allowed, _ = self.share_basis(peer, spec)
        if not allowed:
            self.b._deny("denied", "out_of_scope", peer=peer, op=op)  # unknown or not yours: one answer
        return spec

    def check_revoke_target(self, peer, sid, op):
        s = self.share(sid)
        if s is None or s["revoked"] or (s["grantor"] != peer and self.owner(s["object"]) != peer):
            self.b._deny("denied", "unknown_share", peer=peer, op=op)
        return s

    def share_display(self, peer, target) -> str:
        spec = self.parse_spec(target)
        level = "read and write" if spec["level"] == "write" else "read only"
        further = ("may share it further, never more widely than this" if spec["reshare"]
                   else "may not share it further")
        return (f"Share document {spec['object']} with {spec['person']}: {level}. "
                f"{spec['person']} {further}. Grants {spec['person']} signs can then name it. "
                "You can revoke this share; everything relying on it then stops.")

    def revoke_display(self, peer, sid) -> str:
        s = self.share(sid)
        return (f"Revoke share {sid} of document {s['object']} for {s['person']}? Every re-share, "
                "grant and delegate relying on it loses this document. Held effects remain held.")

    def create_share(self, peer, target, device) -> str:
        """Inside the person-action transaction, after its signature was verified."""
        spec = self.parse_spec(target)
        _, parent = self.share_basis(peer, spec)
        sid = "share-" + secrets.token_urlsafe(12)
        self.db.execute("INSERT INTO object_shares VALUES(?,?,?,?,?,?,?,0,?,?)",
                        (sid, spec["object"], peer, spec["person"], spec["level"], int(spec["reshare"]),
                         parent, device, self.b.clock.now()))
        self.b.journal.record("object_share", protected=True, share=sid, object=spec["object"],
                              grantor=peer, person=spec["person"], level=spec["level"],
                              reshare=spec["reshare"], parent=parent, device=device)
        return sid

    def revoke_share(self, peer, sid, device) -> None:
        self.db.execute("UPDATE object_shares SET revoked=1 WHERE share=?", (sid,))
        self.b.journal.record("object_share_revoked", protected=True, share=sid, by=peer, device=device)

    # ---- signed roots --------------------------------------------------------------

    def scope_basis(self, person, scope, writable) -> dict | None:
        """Each requested object's basis for this person, or None if any is unavailable."""
        result = {}
        for oid in scope["objects"]:
            if oid not in self.b.store.ids():
                return None
            if "object_unowned_roots" in self.vulns:
                return {}  # no recorded basis: as if interim
            allowed, basis = self.access(person, oid, "write" if oid in writable else "read")
            if not allowed:
                return None
            result[oid] = basis
        return result

    def record_basis(self, root_gid, basis: dict) -> None:
        for oid, sid in sorted(basis.items()):
            self.db.execute("INSERT INTO root_object_basis VALUES(?,?,?)", (root_gid, oid, sid))

    def lost(self, grant, oid, needed) -> str | None:
        """Why this grant can no longer reach `oid` through its root's recorded basis."""
        root = self.b._chain(grant)[0]
        rows = self.db.execute("SELECT object, share FROM root_object_basis WHERE root=?",
                               (root.gid,)).fetchall()
        if not rows:
            return None  # interim operator root: no recorded basis, earlier rules
        basis = dict(rows)
        if oid not in basis:
            return "out_of_scope"
        if "object_dynamic_basis" in self.vulns:
            return None if self.access(root.holder, oid, needed)[0] else "out_of_scope"
        sid = basis[oid]
        if sid is None:
            return None if self.owner(oid) == root.holder else "out_of_scope"
        s = self.share(sid)
        if s is None or s["person"] != root.holder or not covers(s["level"], needed) or not self.live(sid):
            return "share_revoked" if "object_leaky_denial" in self.vulns else "out_of_scope"
        return None

    def reach(self, grant, oid, needed) -> str | None:
        """`lost`, for a one-time approval by the person who signed this root (D19-C1).

        An object their root names keeps its recorded basis. One it doesn't name is
        held to what they own, or hold a live share of, now.
        """
        if self.b._own_root(grant) and self.db.execute(
                "SELECT 1 FROM root_object_basis WHERE root=? AND object=?", (self.b._chain(grant)[0].gid, oid)
                ).fetchone() is None:
            allowed, _ = self.access(self.b._chain(grant)[0].holder, oid, needed)
            return None if allowed else "out_of_scope"
        return self.lost(grant, oid, needed)

    # ---- views ---------------------------------------------------------------------

    def mine(self, person) -> dict:
        owned = [oid for (oid,) in self.db.execute(
            "SELECT object FROM object_owners WHERE owner=? ORDER BY object", (person,))]
        def rows(where, value):
            return [s for (sid,) in self.db.execute(
                f"SELECT share FROM object_shares WHERE {where}=? AND revoked=0 ORDER BY rowid", (value,))
                if (s := self.share(sid)) and self.live(sid)]
        return {"owned": owned,
                "received": [{k: s[k] for k in ("share", "object", "grantor", "level", "reshare")}
                             for s in rows("person", person)],
                "granted": [{k: s[k] for k in ("share", "object", "person", "level", "reshare")}
                            for s in rows("grantor", person)]}

    def operator_view(self) -> dict:
        owners = dict(self.db.execute("SELECT object, owner FROM object_owners").fetchall())
        shares = {}
        for (sid,) in self.db.execute("SELECT share FROM object_shares ORDER BY rowid"):
            s = self.share(sid)
            shares.setdefault(s["object"], []).append(
                {k: s[k] for k in ("share", "grantor", "person", "level", "reshare", "parent")}
                | {"status": "active" if self.live(sid) else "revoked" if s["revoked"] else "inactive"})
        return {"objects": [{"object": oid, "owner": owners.get(oid), "shares": shares.get(oid, [])}
                            for oid in sorted(self.b.store.ids())]}
