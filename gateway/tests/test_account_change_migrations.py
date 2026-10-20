"""Schema 6 preserves real older code's requests, accounts and held effects."""
import json
import sqlite3

import pytest

from purser import migrations
from purser.broker import Broker
from purser.clock import VirtualClock
from purser.journal import Journal
from purser.receiver import FakeReceiver
from purser.store import VersionedStore
from test_migrations import copy_of
from test_root_request_migrations import NoNewWork


def test_step36_pending_and_approved_consent_and_held_effect_survive(tmp_path):
    path, _ = copy_of("step36", tmp_path)
    info = json.loads((path.parent / "http35.json").read_text())
    requests = json.loads((path.parent / "roots36.json").read_text())
    with sqlite3.connect(path) as db:
        old = {t: db.execute("SELECT * FROM " + t).fetchall()
               for t in ("root_requests", "accounts", "credential_versions", "devices", "sessions", "pools", "grants")}
    b = Broker(VersionedStore(), FakeReceiver(), VirtualClock(), Journal(), db_path=path, http_client=NoNewWork())
    assert b.schema["from"] == 5 and b.schema["to"] == migrations.LATEST
    for table, rows in old.items():
        assert b.db.execute("SELECT * FROM " + table).fetchall() == rows
    for key in ("completed", "held"):
        assert b.http_send("fixture-client", info["handle"], method="POST", url="https://fixture35.example/echo-auth",
                           body=(key + "35").encode(), idem=key + "35") == info[key]
    assert (b.pool("policy:fixture35").spent, b.pool("policy:fixture35").reserved) == (1, 1)
    assert b.root_requests.status("fixture-client", requests["approved36"])["status"] == "approved"
    assert b.root_requests.status("fixture-client", requests["pending36"])["status"] == "pending"
    assert b.db.execute("SELECT value FROM meta WHERE key='signed_roots'").fetchone()[0] == "1"
    assert not b.db.execute("SELECT 1 FROM account_changes").fetchone()
    with sqlite3.connect(b.schema["backup"]) as saved:
        assert migrations.version(saved) == 5


@pytest.mark.parametrize("vulnerable", [False, True])
def test_schema6_failure_is_transactional(tmp_path, vulnerable):
    path, _ = copy_of("step36", tmp_path)
    before = path.read_bytes()
    def broken(db):
        migrations._account_changes(db)
        raise RuntimeError("synthetic schema 6 failure")
    with sqlite3.connect(path, isolation_level=None) as db:
        with pytest.raises(RuntimeError, match="synthetic schema"):
            migrations.migrate(db, path, ["migrate_without_transaction"] if vulnerable else [],
                               migrations=[*[m for m in migrations.MIGRATIONS if m[0] < 6], (6, "broken", broken)])
        assert migrations.version(db) == 5
        assert bool(db.execute("SELECT 1 FROM sqlite_master WHERE name='account_changes'").fetchone()) is vulnerable
    assert (path.read_bytes() != before) is vulnerable
