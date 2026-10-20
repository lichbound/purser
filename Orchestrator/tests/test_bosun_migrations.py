"""Old-code fixtures, read-only tools, rollback and named vulnerable controls."""

import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys

import pytest

from bosun import migrations, state_json, worker
from bosun.assignments import WorkerState
from bosun.channel import ChannelServer, channel_identity, read_bundle, secret_file
from bosun.demo import restore
from bosun.ledger import Ledger
from bosun.metrics import metrics
from bosun.inspect import inspect_run
from bosun.schedule import tick
from bosun.service_run import configuration
from bosun.tls import certificate
from bosun.workflow import STEPS, Workflow
from saved_state_driver import SavedWorker

FIXTURES = Path(__file__).parent / "fixtures"


def saved(tmp_path, era="8", outcome="held"):
    target = tmp_path / f"slice{era}-{outcome}"
    shutil.copytree(FIXTURES / f"slice-{era}" / outcome, target)
    for p in target.rglob("*"):
        if p.is_file():
            p.chmod(0o600)
    return target


def rows(db):
    return {name: [tuple(row) for row in db.execute(f'SELECT * FROM "{name}" ORDER BY rowid')]
            for name in migrations.tables(db) if not name.startswith("sqlite_")}


def tree_bytes(directory):
    # SQLite mode=ro can create SHM reader marks and an empty WAL. Compare
    # every database, committed WAL and JSON byte, excluding that bookkeeping.
    return {str(p.relative_to(directory)): p.read_bytes() for p in directory.rglob("*")
            if p.is_file() and not p.name.endswith("-shm")
            and not (p.name.endswith("-wal") and p.stat().st_size == 0)}


@pytest.mark.parametrize("era", ["5", "7", "8"])
def test_fixture_provenance(era):
    root = FIXTURES / f"slice-{era}"
    manifest = json.loads((root / "provenance.json").read_text())
    assert len(manifest["commit"]) == 40
    for path, digest in manifest["files"].items():
        assert hashlib.sha256((root / path).read_bytes()).hexdigest() == digest
    for path in root.rglob("*.sqlite"):
        with sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True) as db:
            assert migrations.version(db) == 0


@pytest.mark.parametrize("era", ["5", "7", "8"])
@pytest.mark.parametrize("outcome", ["complete", "held"])
def test_saved_runs_resume_without_reissuance(tmp_path, era, outcome):
    root = saved(tmp_path, era, outcome)
    manifest = json.loads((root / "manifest.json").read_text())
    service = restore(json.loads((root / "fake-service.json").read_text()))
    original_service = copy.deepcopy(service.__dict__)
    path = root / "run.sqlite"
    with sqlite3.connect(path) as before:
        original = rows(before)
    worker_rows = {}
    for role in STEPS:
        with sqlite3.connect(root / "workers" / role / "work.sqlite") as before:
            worker_rows[role] = rows(before)
    ledger = Ledger(path)
    workers = {role: SavedWorker(root / "workers" / role, service.client(role)) for role in STEPS}
    try:
        assert all(rows(proxy.state.db) == worker_rows[role] for role, proxy in workers.items())
        assert migrations.version(ledger.db) == 1
        current = rows(ledger.db)
        assert all(current[name] == value for name, value in original.items())
        if era == "5":
            assert not current["events"]  # No fabricated pre-slice-7 observations.
        else:
            assert current["events"]
        engine = Workflow(ledger, service.client("coordinator"), workers)
        # A saved publication receipt returns without reaching the simulator.
        state = workers["analyst_a"].state
        command = state.db.execute("SELECT * FROM commands WHERE op='obj.write' AND state='done'").fetchone()
        op, handle, args, context = json.loads(command["fingerprint"])
        count = len(service.calls)
        assert state.invoke(command["id"], op, handle, args, context) == json.loads(command["reply"])
        assert len(service.calls) == count
        calls = len(service.calls)
        result = engine.advance(manifest["run"])
        assert result["state"] == ("complete" if outcome == "complete" else "paused")
        # Observe the independent simulator, not the coordinator's claims.
        for name in ("objects", "grants", "pools", "replays", "deliveries", "decisions"):
            assert getattr(service, name) == original_service[name], name
        assert not any(c["op"] in {"handle.derive", "invite.create", "obj.write", "mail.send"}
                       for c in service.calls[calls:])
        ids = {r[0]: r[4] for r in original["outbox"]}
        assert all(row["request"] == ids[row["id"]] for row in ledger.all("SELECT * FROM outbox") if row["id"] in ids)
        if outcome == "held":
            assert any(p["reserved"] for p in service.pools.values())
            decision = next(d for d in service.decisions.values() if d["status"] == "uncertain")
            # Only independently supplied settlement advances the same run.
            service.settle(decision["decision"])
            assert engine.advance(manifest["run"])["state"] == "complete"
            assert len(service.deliveries) == len(original_service["deliveries"])
            assert {d["idem"] for d in service.decisions.values()} == {d["idem"] for d in original_service["decisions"].values()}
        for role, proxy in workers.items():
            backup = sqlite3.connect(proxy.state.migration["backup"])
            try:
                assert rows(backup)["current"] == rows(proxy.state.db)["current"]
            finally:
                backup.close()
    finally:
        for proxy in workers.values():
            proxy.close()
        ledger.close()


@pytest.mark.parametrize("era", ["5", "7", "8"])
def test_read_only_tools_do_not_migrate_old_ledgers(tmp_path, era):
    root = saved(tmp_path, era)
    service = restore(json.loads((root / "fake-service.json").read_text()))
    run = json.loads((root / "manifest.json").read_text())["run"]
    before = tree_bytes(root)
    ledger = Ledger(root / "run.sqlite", read_only=True)
    try:
        assert ledger.migration["to"] == 0
        coordinator = service.client("coordinator")
        coordinator.negotiate()
        assert inspect_run(ledger, coordinator, run)["run"] == run
        assert metrics(ledger, coordinator, run)["runs"]
        assert ledger.db.total_changes == 0
    finally:
        ledger.close()
    assert tree_bytes(root) == before


@pytest.mark.parametrize("kind", ["ledger", "worker", "channel"])
def test_copy_before_migration_only_once(tmp_path, kind):
    root = saved(tmp_path)
    path = {"ledger": root / "run.sqlite", "worker": root / "workers/sender/work.sqlite",
            "channel": root / "channel/channel.sqlite"}[kind]
    before = path.read_bytes()
    with sqlite3.connect(path, isolation_level=None) as db:
        old = rows(db)
        result = migrations.migrate(db, path, kind)
        backup = Path(result["backup"])
        assert backup.parent == path.parent and backup.stat().st_mode & 0o077 == 0
        assert backup.stat().st_size == len(before)
        with sqlite3.connect(backup) as copy_db:
            assert migrations.version(copy_db) == 0 and rows(copy_db) == old
        assert migrations.migrate(db, path, kind)["backup"] is None
        assert len(list(path.parent.glob(path.name + ".v*.bak"))) == 1
    fresh = tmp_path / (kind + ".sqlite")
    db, result = migrations.open_database(fresh, kind)
    db.close()
    assert result["backup"] is None


@pytest.mark.parametrize("kind", ["ledger", "worker", "channel"])
@pytest.mark.parametrize("vulnerable", [False, True])
def test_failed_migration_rolls_back_schema_rows_and_version(tmp_path, kind, vulnerable):
    path = tmp_path / "state.sqlite"
    db, _ = migrations.open_database(path, kind)
    old = rows(db)
    def broken(db):
        db.execute("CREATE TABLE planted (id TEXT)")
        db.execute("INSERT INTO planted VALUES ('must disappear')")
        db.execute("PRAGMA user_version=2")
        raise RuntimeError("planted failure")
    steps = [*migrations.MIGRATIONS[kind], (2, "test failure", broken)]
    try:
        with pytest.raises(RuntimeError, match="planted failure"):
            migrations.migrate(db, path, kind, migrations=steps,
                vulnerabilities=["migrate_without_transaction"] if vulnerable else [])
        assert (rows(db) != old) is vulnerable
        assert (migrations.version(db) != 1) is vulnerable
    finally:
        db.close()


@pytest.mark.parametrize("vulnerable", [False, True])
def test_copy_failure_prevents_any_migration(tmp_path, monkeypatch, vulnerable):
    root = saved(tmp_path)
    path = root / "run.sqlite"
    before = path.read_bytes()
    def fail(*args):
        raise OSError("copy unavailable")
    monkeypatch.setattr(migrations, "backup", fail)
    if vulnerable:
        Ledger(path, vulnerabilities=["migrate_without_copy"]).close()
    else:
        with pytest.raises(OSError, match="copy unavailable"):
            Ledger(path)
    assert (path.read_bytes() != before) is vulnerable


@pytest.mark.parametrize("kind", ["ledger", "worker", "channel"])
@pytest.mark.parametrize("vulnerable", [False, True])
def test_newer_state_refused_before_writer_changes(tmp_path, kind, vulnerable):
    path = tmp_path / "future.sqlite"
    db, _ = migrations.open_database(path, kind)
    db.execute("PRAGMA user_version=42")
    db.close()
    before = path.read_bytes()
    def open_it():
        if kind == "ledger":
            return Ledger(path, vulnerabilities=["ignore_newer_state"] if vulnerable else [])
        return migrations.open_database(path, kind, vulnerabilities=["ignore_newer_state"] if vulnerable else [])[0]
    if vulnerable:
        open_it().close()
    else:
        with pytest.raises(state_json.NewerState, match="newer.*Bosun"):
            open_it()
    assert path.read_bytes() == before
    assert not list(tmp_path.glob("*.bak"))


@pytest.mark.parametrize("vulnerable", [False, True])
def test_named_read_only_control(tmp_path, vulnerable):
    root = saved(tmp_path, "5")
    before = tree_bytes(root)
    Ledger(root / "run.sqlite", read_only=True,
           vulnerabilities=["read_only_migrates"] if vulnerable else []).close()
    assert (tree_bytes(root) != before) is vulnerable


def test_read_only_needs_migration_and_rejects_future(tmp_path):
    path = tmp_path / "empty.sqlite"
    sqlite3.connect(path).close()
    before = path.read_bytes()
    with pytest.raises(migrations.MigrationNeeded, match="migration needed"):
        Ledger(path, read_only=True)
    assert path.read_bytes() == before
    writer = Ledger(path)
    writer.db.execute("PRAGMA user_version=42")
    writer.close()
    before = path.read_bytes()
    with pytest.raises(state_json.NewerState, match="newer"):
        Ledger(path, read_only=True)
    assert path.read_bytes() == before


@pytest.mark.parametrize("module", ["bosun.inspect", "bosun.metrics"])
def test_newer_state_refused_by_read_only_cli(tmp_path, module):
    path = tmp_path / "future.sqlite"
    ledger = Ledger(path)
    ledger.db.execute("PRAGMA user_version=42")
    ledger.close()
    config = tmp_path / "coordinator.json"
    secret_file(config, {"address": "127.0.0.1:1", "pin": "0" * 64, "peer": "coordinator",
                         "key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="})
    before = tree_bytes(tmp_path)
    result = subprocess.run([sys.executable, "-m", module, "--ledger", str(path),
        "--config", str(config), "--run", "saved"], capture_output=True, text=True)
    assert result.returncode and "newer" in result.stderr
    assert tree_bytes(tmp_path) == before


@pytest.mark.parametrize("kind", ["coordinator.json", "schedule.json", "worker identity",
                                  "channel identity", "channel registration", "metrics"])
def test_json_versions_explicit_and_future_refused(kind):
    old = {"some_id": "unchanged"}
    if kind == "metrics":
        with pytest.raises(ValueError, match="regenerate"):
            state_json.document(old, kind)
    else:
        assert state_json.document(old, kind) == {**old, "schema": 1}
        assert "schema" not in old
    with pytest.raises(state_json.NewerState, match="newer"):
        state_json.document({**old, "schema": 2}, kind)
    assert state_json.document({"schema": 2}, kind, vulnerabilities=["ignore_newer_state"])["schema"] == 2
    for invalid in (True, -1, "1", None):
        with pytest.raises(ValueError, match="invalid schema"):
            state_json.document({"schema": invalid}, kind)


def test_saved_schedule_keeps_reservation_and_configuration_fingerprint(tmp_path):
    root = saved(tmp_path)
    config = root / "coordinator.json"
    before = config.read_bytes()
    old = json.loads((root / "schedule.json").read_text())
    calls = []
    def paused(config, directory, run):
        calls.append((str(directory), run))  # No access to the archived absolute path.
        return {"state": "paused"}
    result = tick(config, tmp_path / "elsewhere", "different-name", runner=paused)
    assert calls == [(old["active"]["directory"], old["active"]["run"])]
    assert result["reserved"] and result["run"] == old["active"]["run"]
    assert config.read_bytes() == before
    upgraded = {**json.loads(before), "schema": 1}
    secret_file(config, upgraded)
    assert configuration(config) == {k: v for k, v in upgraded.items() if k != "schema"}
    assert tick(config, tmp_path / "another", "other", runner=paused)["run"] == result["run"]


def test_future_schedule_and_metrics_never_release(tmp_path):
    root = saved(tmp_path)
    path = root / "schedule.json"
    state = json.loads(path.read_text())
    path.write_text(json.dumps({**state, "schema": 2}))
    before = path.read_bytes()
    with pytest.raises(state_json.NewerState):
        tick(root / "coordinator.json", tmp_path / "runs", "weekly", runner=lambda *args: pytest.fail("dispatched"))
    assert path.read_bytes() == before
    state["active"]["directory"] = str(tmp_path / "reserved")
    secret_file(path, state)
    sample = tmp_path / "reserved/controller/metrics.json"
    sample.parent.mkdir(parents=True)
    sample.write_text(json.dumps({"schema": 2, "available": True}))
    sample.chmod(0o600)
    before = path.read_bytes()
    with pytest.raises(state_json.NewerState):
        tick(root / "coordinator.json", tmp_path / "runs", "weekly", runner=lambda *args: pytest.fail("dispatched"))
    assert path.read_bytes() == before


@pytest.mark.parametrize("era", ["5", "7", "8"])
def test_saved_worker_identity_and_channel_registry_survive(tmp_path, monkeypatch, era):
    root = saved(tmp_path, era)
    service = restore(json.loads((root / "fake-service.json").read_text()))
    state = root / "workers/analyst_a"
    old = json.loads((state / "identity.json").read_text())
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from bosun.client import encode, decode
    from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption
    def connect(address, pin, peer, raw, **kwargs):
        client = service.client(peer)
        client.key = Ed25519PrivateKey.from_private_bytes(raw)
        return client
    monkeypatch.setattr(worker, "WireClient", connect)
    client, lock = worker.identity(state, old)
    try:
        new = json.loads((state / "identity.json").read_text())
        assert {k: v for k, v in new.items() if k != "schema"} == old
        assert new["schema"] == 1
        channel = json.loads((state / "channel-key.json").read_text())
        key = channel_identity(state, client)
        assert encode(key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())) == channel["key"]
    finally:
        os.close(lock)
    cert, key, _ = certificate(tmp_path / "tls")
    dbpath = root / "channel/channel.sqlite"
    with sqlite3.connect(dbpath) as db:
        before = rows(db)
    server = ChannelServer(dbpath.parent, cert, key, port=0)
    try:
        assert migrations.version(server.db) == 1
        assert rows(server.db) == before
    finally:
        server.close()


def test_ordered_migrations_and_one_copy_for_chain(tmp_path):
    root = saved(tmp_path)
    path = root / "run.sqlite"
    steps = [*migrations.MIGRATIONS["ledger"], (2, "additive test", lambda db: db.execute("CREATE TABLE extra (id TEXT)"))]
    with sqlite3.connect(path, isolation_level=None) as db:
        result = migrations.migrate(db, path, "ledger", migrations=steps)
        assert result["to"] == 2 and len(result["applied"]) == 2
        assert len(list(root.glob("*.bak"))) == 1
        with pytest.raises(ValueError, match="ordered"):
            migrations.migrate(db, path, "ledger", migrations=list(reversed(steps)))


def test_failure_at_version_bump_rolls_back_action(tmp_path):
    path = tmp_path / "state.sqlite"
    db, _ = migrations.open_database(path, "worker")
    steps = [*migrations.MIGRATIONS["worker"], (2, "test", lambda db: db.execute("CREATE TABLE extra (id TEXT)"))]
    db.set_authorizer(lambda op, name, value, *rest: sqlite3.SQLITE_DENY
        if op == sqlite3.SQLITE_PRAGMA and name == "user_version" and value is not None else sqlite3.SQLITE_OK)
    try:
        with pytest.raises(sqlite3.DatabaseError):
            migrations.migrate(db, path, "worker", migrations=steps)
        assert "extra" not in migrations.tables(db) and migrations.version(db) == 1
    finally:
        db.close()


def test_worker_and_channel_openers_refuse_future(tmp_path):
    path = tmp_path / "work.sqlite"
    db, _ = migrations.open_database(path, "worker")
    db.execute("PRAGMA user_version=42")
    db.close()
    with pytest.raises(state_json.NewerState):
        WorkerState(tmp_path, None)
    db, _ = migrations.open_database(tmp_path / "channel.sqlite", "channel")
    db.execute("PRAGMA user_version=42")
    db.close()
    before = tree_bytes(tmp_path)
    with pytest.raises(state_json.NewerState):
        ChannelServer(tmp_path, "unused-certificate", "unused-key", port=0)
    assert tree_bytes(tmp_path) == before


def test_identity_and_config_future_refused_without_changes(tmp_path):
    directory = tmp_path / "worker"
    directory.mkdir()
    path = directory / "identity.json"
    path.write_text('{"schema":2}')
    before = path.read_bytes()
    with pytest.raises(state_json.NewerState):
        worker.identity(directory, {})
    assert path.read_bytes() == before
    config = tmp_path / "coordinator.json"
    config.write_text('{"schema":2}')
    config.chmod(0o600)
    with pytest.raises(state_json.NewerState):
        configuration(config)
    # No new key or enrollment is attempted under an unsupported format.
    assert not list(directory.glob("*.sqlite"))


def test_export_does_not_overwrite_newer_metrics(tmp_path):
    from bosun.service_run import export_metrics
    path = tmp_path / "metrics.json"
    path.write_text('{"schema":2}')
    path.chmod(0o600)
    before = path.read_bytes()
    with pytest.raises(state_json.NewerState):
        export_metrics(None, None, "run", path)
    assert path.read_bytes() == before


def test_copy_contains_committed_wal_and_precedes_action(tmp_path):
    root = saved(tmp_path, "5")
    path = root / "run.sqlite"
    old = sqlite3.connect(path, isolation_level=None)
    old.execute("PRAGMA wal_autocheckpoint=0")
    old.execute("UPDATE pauses SET reason='saved in WAL'")
    def action(db):
        copies = list(path.parent.glob(path.name + ".v*.bak"))
        assert len(copies) == 1
        with sqlite3.connect(copies[0]) as backup:
            assert migrations.version(backup) == 0
            assert backup.execute("SELECT reason FROM pauses").fetchone()[0] == "saved in WAL"
        migrations.ledger_baseline(db)
    db = sqlite3.connect(path, isolation_level=None)
    try:
        migrations.migrate(db, path, "ledger", migrations=[(1, "checked baseline", action)])
    finally:
        db.close()
        old.close()


def test_migration_failure_preserves_database_bytes(tmp_path):
    root = saved(tmp_path, "5")
    path = root / "run.sqlite"
    before = path.read_bytes()
    def broken(db):
        db.execute("CREATE TABLE extra (id TEXT)")
        db.execute("UPDATE runs SET state='destroyed'")
        raise RuntimeError("failure")
    with sqlite3.connect(path, isolation_level=None) as db:
        with pytest.raises(RuntimeError):
            migrations.migrate(db, path, "ledger", migrations=[(1, "test", broken)])
    assert path.read_bytes() == before


def test_actual_service_restart_migrates_legacy_state_without_new_work(tmp_path):
    from service_fixture import Service
    from bosun.service_run import execute
    class Crash(BaseException):
        pass
    service = Service(tmp_path)
    try:
        config = service.enroll()
        directory = tmp_path / "run"
        def crash(point, row):
            if point == "reply" and row["method"] == "compute":
                raise Crash()
        with pytest.raises(Crash):
            execute(config, directory, "migration9", checkpoint=crash)
        identities = {str(p.relative_to(directory)): json.loads(p.read_text())["key"]
                      for p in directory.rglob("identity.json")}
        for path in directory.rglob("*.sqlite"):
            with sqlite3.connect(path) as db:
                db.execute("PRAGMA user_version=0")
        assert execute(config, directory, "migration9")["state"] == "complete"
        assert identities == {str(p.relative_to(directory)): json.loads(p.read_text())["key"]
                              for p in directory.rglob("identity.json")}
        assert not (service.state / "store/objects/bosun-draft-a/3.data").exists()
        assert len(service.provider.smtp_log.read_text().splitlines()) == 1
        assert len([e for e in service.effects() if e["status"] == "published"]) == 3
        assert len(list(directory.rglob("*.bak"))) == 5
    finally:
        service.close()


# ---- review (Claude, 2026-10-19) ----

@pytest.mark.parametrize("kind", ["ledger", "worker", "channel"])
def test_one_version_newer_is_already_refused(tmp_path, kind):
    """The boundary itself: latest + 1, not only a version far beyond it."""
    path = tmp_path / f"{kind}.sqlite"
    db, _ = migrations.open_database(path, kind)
    latest = migrations.MIGRATIONS[kind][-1][0]
    db.execute(f"PRAGMA user_version={latest + 1}")
    db.close()
    with pytest.raises(state_json.NewerState, match="newer"):
        migrations.open_database(path, kind)


def test_a_legacy_ledger_marked_for_another_schema_is_refused_by_the_writer(tmp_path):
    path = tmp_path / "ledger.sqlite"
    db = sqlite3.connect(path, isolation_level=None)
    db.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    db.execute("INSERT INTO meta VALUES ('schema', '2')")  # user_version stays 0
    db.close()
    with pytest.raises(state_json.NewerState, match="legacy ledger schema"):
        migrations.open_database(path, "ledger")


def test_a_second_opener_rechecks_inside_its_transaction(tmp_path, monkeypatch):
    """Two Bosun processes open the same unversioned ledger. One migrates first; the
    other, which read version 0 before waiting for the lock, must not migrate again."""
    path = tmp_path / "ledger.sqlite"
    applied = []
    steps = [(1, "count", lambda db: applied.append(1))]
    first = sqlite3.connect(path, isolation_level=None)
    second = sqlite3.connect(path, isolation_level=None)
    second.execute("CREATE TABLE marker (x)")  # an existing database, so a copy is made
    real = migrations.check
    stale = {"left": 1}

    def check(db, kind, **kw):
        if db is first and stale["left"]:
            stale["left"] -= 1
            migrations.migrate(second, path, kind, migrations=steps)  # the other process wins
            return 0, steps  # what this process read before it got the lock
        return real(db, kind, **kw)

    monkeypatch.setattr(migrations, "check", check)
    result = migrations.migrate(first, path, "ledger", migrations=steps)
    assert applied == [1] and result["applied"] == []
    assert len(list(tmp_path.glob("ledger.sqlite.v*.bak"))) == 1
    first.close()
    second.close()


@pytest.mark.parametrize("kind", ["ledger", "worker", "channel"])
def test_a_new_database_is_the_owners_alone(tmp_path, kind):
    path = tmp_path / f"{kind}.sqlite"
    db, _ = migrations.open_database(path, kind)
    db.close()
    assert path.stat().st_mode & 0o077 == 0
