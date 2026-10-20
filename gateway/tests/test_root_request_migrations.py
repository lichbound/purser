"""Schema 5 on an account-era database written by released step 35 code."""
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


class NoNewWork:
    def send(self, *args):
        raise AssertionError("migration or replay must not issue work")


def test_step35_accounts_completed_and_held_effects_survive(tmp_path):
    path, _ = copy_of("step35", tmp_path)
    info = json.loads((path.parent / "http35.json").read_text())
    with sqlite3.connect(path) as db:
        old_sessions = db.execute("SELECT peer,key FROM sessions").fetchall()
        old_accounts = db.execute("SELECT * FROM accounts").fetchall()
    b = Broker(VersionedStore(), FakeReceiver(), VirtualClock(), Journal(), db_path=path,
               http_client=NoNewWork())
    assert b.schema["from"] == 4 and b.schema["to"] == migrations.LATEST
    assert b.db.execute("SELECT peer,key FROM sessions").fetchall() == old_sessions
    assert b.db.execute("SELECT * FROM accounts").fetchall() == old_accounts
    for key in ("completed", "held"):
        result = b.http_send("fixture-client", info["handle"], method="POST",
                            url="https://fixture35.example/echo-auth", body=(key + "35").encode(),
                            idem=key + "35")
        assert result == info[key]
    pool = b.pool("policy:fixture35")
    assert (pool.spent, pool.reserved) == (1, 1)
    assert b.root_requests.caps is None
    assert not b.db.execute("SELECT 1 FROM root_requests").fetchone()
    with sqlite3.connect(b.schema["backup"]) as saved:
        assert migrations.version(saved) == 4
        assert saved.execute("SELECT spent,reserved FROM pools WHERE pid='policy:fixture35'").fetchone() == (1, 1)


@pytest.mark.parametrize("vulnerable", [False, True])
def test_schema5_failure_is_transactional(tmp_path, vulnerable):
    path, _ = copy_of("step35", tmp_path)
    before = path.read_bytes()
    def broken(db):
        migrations._root_requests(db)
        raise RuntimeError("synthetic schema 5 failure")
    with sqlite3.connect(path, isolation_level=None) as db:
        with pytest.raises(RuntimeError, match="synthetic schema"):
            migrations.migrate(db, path, ["migrate_without_transaction"] if vulnerable else [],
                               migrations=[*[m for m in migrations.MIGRATIONS if m[0] < 5], (5, "broken", broken)])
        assert migrations.version(db) == 4
        assert bool(db.execute("SELECT 1 FROM sqlite_master WHERE name='root_requests'").fetchone()) is vulnerable
    assert (path.read_bytes() != before) is vulnerable
