"""`purser-admin check`: is this Purser set up right? A read-only first-run and pre-upgrade check.

With the service running, it asks the service (the `check` operator operation)
and adds what only a running service knows: the clock, the Locker, held
effects, account health, the portal's listener and notices. Without one, it
reads the state directory as it stands, before anything binds: the settings,
file modes, certificates and the database's schema, opened read-only. Either
way it changes nothing, migrates nothing, and never reads a credential, key,
token or document. Each finding is `ok`, `warn` (works, but look) or `fail`
(won't start, or is unsafe as configured).
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import sqlite3
import stat
import time
from pathlib import Path

from . import fronts, migrations

CERT_SOON_DAYS = {"gateway": 30, "portal": 14}  # warn when a certificate ends sooner


CLOCK_PAUSED = ("uncertain: this machine restarted, so grants and approvals are paused until its time agrees "
                "with network time (`timedatectl`), or you run `purser-admin clock confirm` (D7)")


def _item(check: str, status: str, detail: str) -> dict:
    return {"check": check, "status": status, "detail": detail}


def summarize(service: str, items: list[dict]) -> dict:
    counts = {s: sum(i["status"] == s for i in items) for s in ("ok", "warn", "fail")}
    return {"service": service, "checks": items, "summary": counts}


# ---- what can be read without a running service ----

def _mode(path: Path, want: int, what: str) -> dict:
    if not path.exists():
        return _item(what, "fail", f"{path} is missing")
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & ~want & 0o077:
        return _item(what, "fail", f"{path} is mode {mode:o}; others may read it (want {want:o})")
    return _item(what, "ok", f"{path} mode {mode:o}")


def _cert(name: str, cert_path, key_path, host: str | None = None) -> list[dict]:
    """A certificate: readable, its key matches, it names `host`, and how long it has left."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    check = f"{name} certificate"
    try:
        cert = x509.load_pem_x509_certificate(Path(cert_path).read_bytes())
    except (OSError, ValueError) as exc:
        return [_item(check, "fail", f"{cert_path} can't be read as a PEM certificate ({type(exc).__name__})")]
    out = []
    try:
        key = serialization.load_pem_private_key(Path(key_path).read_bytes(), password=None)
        same = key.public_key().public_bytes(serialization.Encoding.DER,
                                             serialization.PublicFormat.SubjectPublicKeyInfo) == \
            cert.public_key().public_bytes(serialization.Encoding.DER,
                                           serialization.PublicFormat.SubjectPublicKeyInfo)
        out.append(_item(f"{name} key", "ok" if same else "fail",
                         "matches the certificate" if same else "doesn't match the certificate"))
    except (OSError, ValueError, TypeError) as exc:
        out.append(_item(f"{name} key", "fail", f"{key_path} can't be read ({type(exc).__name__})"))
    if key_path and Path(key_path).exists() and stat.S_IMODE(Path(key_path).stat().st_mode) & 0o077:
        out.append(_item(f"{name} key mode", "warn", f"{key_path} is readable by others; chmod 600"))
    if host is not None:
        try:
            names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value \
                .get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            names = []
        covers = host in names or any(n.startswith("*.") and host.split(".", 1)[-1] == n[2:]
                                      and host.count(".") == n.count(".") for n in names)
        out.append(_item(f"{name} certificate name", "ok" if covers else "fail",
                         f"names {host}" if covers else f"doesn't name {host} (it names {', '.join(names) or 'nothing'})"))
    now = datetime.datetime.now(datetime.timezone.utc)
    utc = datetime.timezone.utc
    not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=utc)
    not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=utc)
    left = (not_after - now).total_seconds() / 86400
    if left <= 0:
        out.append(_item(check, "fail", "expired"))
    elif now < not_before:
        out.append(_item(check, "fail", "not valid yet"))
    elif left < CERT_SOON_DAYS[name]:
        out.append(_item(check, "warn", f"ends in {left:.0f} days; renew it"
                         + (" (tailscale cert; the portal picks it up without a restart)" if name == "portal" else "")))
    else:
        out.append(_item(check, "ok", f"valid for {left:.0f} more days"))
    return out


def _settings(state: Path):
    from .service import load_settings
    return load_settings(state, argparse.Namespace())


def _schema_on_disk(state: Path) -> dict:
    db = state / "broker.db"
    if not db.exists():
        return _item("schema", "ok", f"no database yet; the first start creates schema {migrations.LATEST}")
    conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        found = conn.execute("PRAGMA user_version").fetchone()[0]
    finally:
        conn.close()
    if found == migrations.LATEST:
        return _item("schema", "ok", f"{found} (current)")
    if found < migrations.LATEST:
        return _item("schema", "warn", f"{found}; the next start migrates it to {migrations.LATEST}, "
                     "saving a copy first")
    return _item("schema", "fail", f"{found} is newer than this Purser ({migrations.LATEST}); it won't start")


def _config_items(state: Path, settings: dict) -> list[dict]:
    """What the settings and the files beside them say, the same with or without a service."""
    items = [_mode(state, 0o700, "state directory")]
    if (state / "service.json").exists():
        items.append(_mode(state / "service.json", 0o600, "service.json"))
    tpm = settings["locker"] in ("tpm", "linux-tpm")
    items.append(_item("locker backend", "ok" if tpm else "warn",
                       settings["locker"] if tpm else "file: a lab backend, not for a live service (D30)"))
    tls = state / "tls"
    if (tls / "cert.pem").exists():
        items += _cert("gateway", tls / "cert.pem", tls / "key.pem")
    else:
        items.append(_item("gateway certificate", "ok", "not made yet; the first start makes it"))
    caps = settings["root_request_caps"]
    items.append(_item("root authority", "ok" if caps else "warn",
                       "person-signed roots (caps configured)" if caps
                       else "interim: operator-issued roots; configure root_request_caps to cut over (D28-C1)"))
    added = settings.get("networks") or []
    items.append(_item("networks", "ok", "private networks and Tailscale only"
                       + (f", and {', '.join(added)} from service.json" if added else "")))
    portal = settings.get("portal")
    if portal is None:
        items.append(_item("portal", "ok", "not configured"))
    else:
        items += _cert("portal", portal["cert"], portal["key"], portal["rp_id"])
        lab = [k for k in ("push_hosts", "push_ca") if portal.get(k)]
        if lab and tpm:
            items.append(_item("portal lab settings", "warn",
                               f"{', '.join(lab)} set on a TPM (live-looking) service; these are for a lab"))
    return items


def _people_items(db, caps, object_ids=None) -> list[dict]:
    """People, their devices and envelopes, from the database (read-only; any connection)."""
    items = []
    persons = [p for (p,) in db.execute("SELECT peer FROM persons ORDER BY peer")]
    active = {p for (p,) in db.execute("SELECT DISTINCT peer FROM devices WHERE status = 'active'")}
    lone = [p for p in persons if p not in active]
    items.append(_item("people", "ok" if not lone else "warn",
                       f"{len(persons)} enrolled" + (f"; no active device: {', '.join(lone)}" if lone else "")))
    if caps:
        envelopes = (caps.get("envelopes") or {})
        missing = [p for p in sorted(active) if p not in envelopes]
        items.append(_item("envelopes", "ok" if not missing else "warn",
                           "every person with a device has one" if not missing else
                           f"none for {', '.join(missing)}: their signed roots can name no recipients or endpoints "
                           "(D31-C1)"))
        owned = {o for (o,) in db.execute("SELECT object FROM object_owners")}
        unowned = len([o for o in object_ids if o not in owned]) if object_ids is not None else 0
        if unowned:
            items.append(_item("document owners", "warn",
                               f"{unowned} documents have no owner; run `purser-admin doc own --owner PERSON` (D31)"))
    for name, path in db.execute("SELECT name, path FROM mounts ORDER BY name") if _has_table(db, "mounts") else []:
        ok = os.path.isdir(path)
        items.append(_item(f"mount {name}", "ok" if ok else "fail",
                           path if ok else f"{path} is not a directory any more"))
    return items


def _has_table(db, name) -> bool:
    return db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)).fetchone() is not None


def offline(state: Path) -> dict:
    """The check without a running service: nothing binds, nothing is migrated or written."""
    state = Path(state).expanduser()
    if not state.is_dir():
        return summarize("not running", [_item("state directory", "fail", f"{state} doesn't exist")])
    try:
        settings = _settings(state)
    except (ValueError, json.JSONDecodeError, OSError) as exc:
        return summarize("not running", [_item("service.json", "fail", f"won't start: {exc}")])
    items = [_item("service", "warn", "not running; checks needing it were skipped")]
    items += _config_items(state, settings)
    schema = _schema_on_disk(state)
    items.append(schema)
    db_path = state / "broker.db"
    if db_path.exists() and schema["status"] == "ok":
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        try:
            items += _people_items(conn, settings["root_request_caps"])
        finally:
            conn.close()
    return summarize("not running", items)


# ---- what a running service adds ----

def live(service) -> dict:
    """The check inside a running service (the `check` operator operation)."""
    b = service.server.broker
    items = [_item("service", "ok", f"running, up {time.time() - service.started:.0f} s")]
    items += _config_items(service.state, service.settings)
    schema = b.schema["to"]
    items.append(_item("schema", "ok" if schema == migrations.LATEST else "fail", f"{schema}"))
    with b.lock:
        items.append(_item("clock", "ok" if b.clock.certain else "warn",
                           "certain" if b.clock.certain else CLOCK_PAUSED))
        locker = b.locker.status()
        items.append(_item("locker", "ok" if locker["available"] else "fail",
                           locker["backend"] if locker["available"] else f"unavailable: {locker['reason']}"))
        held = b.db.execute("SELECT COUNT(*) FROM sends WHERE status IN ('intent', 'uncertain')").fetchone()[0]
        items.append(_item("held effects", "ok" if not held else "warn",
                           "none" if not held else f"{held} uncertain or in flight; `purser-admin reconcile` settles "
                           "what can be settled"))
        items += _people_items(b.db, b.root_requests.caps, list(b.store.ids()))
        if b.root_requests.caps is not None:
            outside = b.root_requests.roots_outside()
            items.append(_item("roots and envelopes", "ok" if not outside else "warn",
                               "every active signed root lies within its person's envelope" if not outside else
                               f"{', '.join(outside)} name a recipient or endpoint their person's envelope no "
                               "longer holds; those uses are refused, and the agent can ask for a fresh root"))
    tools = service.health["tools"]
    failing = sorted(name for name, h in tools.items() if not h.get("ok"))
    items.append(_item("account health", "warn" if failing else "ok",
                       f"failing: {', '.join(failing)}" if failing else
                       (f"{len(tools)} accounts reachable" if service.health["checked"] else "not checked yet")))
    where = {"agents": ("agents' listener", service.status()["remote"])}
    if service.portal is not None:
        where["portal"] = ("portal listener", f"{service.settings['portal']['origin']} on port {service.portal.port}")
    for name, front in service.fronts.items():
        front.wait_tried(fronts.READY_SECONDS)  # just started: give it the moment it takes
        now = front.status()
        restarts = f", restarted {now['restarts']} time{'s' * (now['restarts'] != 1)}" if now["restarts"] else ""
        items.append(_item(where[name][0], "ok" if now["running"] else "fail",
                           f"{where[name][1]}, in its own sandbox{restarts}" if now["running"] else
                           f"off, so nothing answers at {where[name][1]}: {now['reason']}. Trying again by itself"))
    if service.portal is not None:
        n = service.notifier
        items.append(_item("notices", "ok" if n.available else "warn",
                           f"sent {n.stats['sent']}, failed {n.stats['failed']}" if n.available
                           else "unavailable: the Locker can't provide the signing key"))
    return summarize("running", items)



def lines(report: dict) -> list[str]:
    mark = {"ok": "OK  ", "warn": "WARN", "fail": "FAIL"}
    out = [f"{mark[i['status']]}  {i['check']}: {i['detail']}" for i in report["checks"]]
    s = report["summary"]
    out.append(f"{s['ok']} ok, {s['warn']} to look at, {s['fail']} failing (service {report['service']})")
    return out
