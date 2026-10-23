"""Versioned migrations (step 33), against state databases saved by older Purser versions.

`tests/fixtures/state-step24`, `state-step27` and `state-step32` were written
by those steps' own code (`ea19e4f`, `5df2b72`, `5470228`). Step 32's is like
a live service's before versioning: version 0, with step 28's columns
already added. Each has a root grant, an agent's grant, a
revoked grant, one accepted send, a stored HTTP credential, and the
journal. Each test works on a copy; the fixtures never change.
"""

import json
import shutil
import sqlite3
import stat
from pathlib import Path

import pytest

from purser import migrations
from purser.broker import Broker, Denied
from purser.clock import VirtualClock
from purser.journal import Journal
from purser.receiver import FakeReceiver
from purser.store import VersionedStore

FIXTURES = Path(__file__).resolve().parent / "fixtures"
ERAS = ["step24", "step27", "step32", "step33", "step34", "step35", "step36", "step40"]
ACCT = "acct@firm.example"


def copy_of(era, tmp_path):
    shutil.copytree(FIXTURES / f"state-{era}", tmp_path / era)
    key = tmp_path / era / "locker.kek"
    if key.exists():
        key.chmod(0o600)  # Public synthetic fixture key; git doesn't preserve mode 0600.
    return tmp_path / era / "broker.db", json.loads((tmp_path / era / "handles.json").read_text())


def open_broker(db, vulns=()):
    receiver = FakeReceiver()
    return Broker(VersionedStore(), receiver, VirtualClock(), Journal(), db_path=db, vulnerabilities=vulns), receiver


@pytest.mark.parametrize("era", ERAS)
def test_an_older_database_is_brought_up_to_date(era, tmp_path):
    db, handles = copy_of(era, tmp_path)
    b, _ = open_broker(db)
    start = {"step33": 2, "step34": 3, "step35": 4, "step36": 5, "step40": 6}.get(era, 0)
    assert (b.schema["from"], b.schema["to"]) == (start, migrations.LATEST)
    assert [m["version"] for m in b.schema["applied"]] == list(range(start + 1, migrations.LATEST + 1))
    assert migrations.version(b.db) == migrations.LATEST
    assert "idem_window" in migrations._columns(b.db, "http_credentials")
    assert "sent_at" in migrations._columns(b.db, "http_exchanges")
    assert b.db.execute("SELECT 1 FROM sqlite_master WHERE name = 'mail_evidence'").fetchone()


@pytest.mark.parametrize("era", ERAS)
def test_nothing_old_is_lost_or_revived(era, tmp_path):
    db, handles = copy_of(era, tmp_path)
    b, receiver = open_broker(db)
    assert len(b.journal.entries) == handles["journal_entries"]
    assert b.clock.now() >= 10  # the clock carried over, not reset
    assert b.pool("policy:send").spent == 1  # the old send's budget stays spent
    # The old send replays as it was: accepted, and nothing goes out again.
    assert b.send("agent", handles["agent"], ACCT, b"hello from the past", "op-1") == "accepted"
    assert receiver.log == [] and b.pool("policy:send").spent == 1
    # The agent's grant still works; the revoked one stays revoked.
    assert b.send("agent", handles["agent"], ACCT, b"hello from now", "op-2") == "accepted"
    assert b.pool("policy:send").spent == 2
    with pytest.raises(Denied, match="revoked"):
        b.send("helper", handles["revoked"], ACCT, b"x", "op-3")
    # The stored credential survived, with no window (it was set before windows existed).
    cred = b._credential("https://api.example")
    assert (cred.value, cred.idempotent, cred.window) == ("Bearer old-fixture-secret", True, None)
    # New journal entries continue the old numbering.
    ids = [e["id"] for e in b.journal.entries]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize("vulns", [(), ("migrate_without_backup",)], ids=["real", "migrate_without_backup"])
def test_a_copy_is_saved_before_migrating_and_only_then(vulns, tmp_path):
    db, _ = copy_of("step27", tmp_path)
    b, _ = open_broker(db, vulns)
    backups = sorted(db.parent.glob("broker.db.v0-*.bak"))
    if vulns:
        assert backups == [] and b.schema["backup"] is None
        return
    assert [str(p) for p in backups] == [b.schema["backup"]]
    assert stat.S_IMODE(backups[0].stat().st_mode) == 0o600
    old = sqlite3.connect(backups[0])
    assert migrations.version(old) == 0 and "idem_window" not in migrations._columns(old, "http_credentials")
    old.close()
    b.db.close()
    again, _ = open_broker(db)  # already current: nothing to do, no second copy
    assert again.schema["applied"] == [] and sorted(db.parent.glob("broker.db.v0-*.bak")) == backups


def test_a_new_database_starts_current_without_a_backup(tmp_path):
    b, _ = open_broker(tmp_path / "broker.db")
    assert migrations.version(b.db) == migrations.LATEST and b.schema["backup"] is None
    assert list(tmp_path.glob("*.bak")) == []


@pytest.mark.parametrize("vulns", [(), ("ignore_newer_schema",)], ids=["real", "ignore_newer_schema"])
def test_state_from_a_newer_purser_is_refused(vulns, tmp_path):
    db = tmp_path / "broker.db"
    b, _ = open_broker(db)
    b.db.execute(f"PRAGMA user_version = {migrations.LATEST + 1}")
    b.db.close()
    if vulns:
        assert open_broker(db, vulns)[0].schema["applied"] == []
    else:
        with pytest.raises(migrations.NewerSchema, match="newer Purser"):
            open_broker(db)


@pytest.mark.parametrize("vulns", [(), ("migrate_without_transaction",)], ids=["real", "migrate_without_transaction"])
def test_a_migration_that_fails_changes_nothing(vulns, tmp_path):
    db, _ = copy_of("step27", tmp_path)
    conn = sqlite3.connect(db, isolation_level=None)

    def half_done(c):
        c.execute("ALTER TABLE grants ADD COLUMN half_done TEXT")
        raise RuntimeError("the disk filled up")

    steps = migrations.MIGRATIONS + [(migrations.LATEST + 1, "fails partway", half_done)]
    with pytest.raises(RuntimeError):
        migrations.migrate(conn, db, vulns, migrations=steps)
    assert migrations.version(conn) == migrations.LATEST  # the good ones committed, each on its own
    assert ("half_done" in migrations._columns(conn, "grants")) is bool(vulns)
    conn.close()


def test_migrations_are_numbered_in_order():
    numbers = [m[0] for m in migrations.MIGRATIONS]
    assert numbers == list(range(1, len(numbers) + 1)) and migrations.LATEST == numbers[-1]
