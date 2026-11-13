"""Migration 7 (D31) on schema-6 state written by step 40's own code (`bd1914f`)."""
import json

from purser import migrations
from test_migrations import copy_of, open_broker


def test_ownership_tables_arrive_and_nothing_old_changes(tmp_path):
    db, handles = copy_of("step40", tmp_path)
    b, _ = open_broker(db)
    assert (b.schema["from"], b.schema["to"]) == (6, migrations.LATEST)
    assert [m["version"] for m in b.schema["applied"]] == list(range(7, migrations.LATEST + 1))
    for table in ("object_owners", "object_shares", "root_object_basis"):
        assert b.db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0
    assert len(b.journal.entries) == handles["journal_entries"]


def test_a_root_signed_before_owners_keeps_its_scope_until_it_ends(tmp_path):
    # Documented limit: roots signed before step 41 have no recorded basis and
    # keep their signed object scope until they expire (at most 7 days) or are revoked.
    db, _ = copy_of("step40", tmp_path)
    rid = json.loads((tmp_path / "step40" / "roots40.json").read_text())["approved40"]
    b, _ = open_broker(db)
    b.store.create("obj-fixture40", b"pre-ownership document")
    handle = b.root_requests.status("fixture-client", rid)["handle"]
    assert b.read("fixture-client", handle, "obj-fixture40")[1] == b"pre-ownership document"
    b.root_requests.caps = {"ops": ["read"], "max_seconds": 3600, "budgets": {}}
    # New signed roots need the person to own or be shared the object.
    import pytest
    from purser.broker import Denied
    with pytest.raises(Denied, match="out_of_scope"):
        b.root_requests.request("fixture-client", "fixture-person",
                                {"ops": ["read"], "objects": ["obj-fixture40"], "budget": 0, "expires_in": 60}, "new41")
    b.assign_owners("fixture-person")
    assert b.root_requests.request("fixture-client", "fixture-person",
                                   {"ops": ["read"], "objects": ["obj-fixture40"], "budget": 0,
                                    "expires_in": 60}, "new41b")["status"] == "pending"
