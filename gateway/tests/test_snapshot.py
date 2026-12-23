"""Snapshots and restores behind a fence (D35(5), D35-C3, step 57).

In-process broker on a real state directory (database, file store, lab Locker
key). A snapshot is taken as the service takes it; a restore runs on the stopped
state; outcomes are read back from the restored database and a broker opened on it.
"""
import json
import os
import sqlite3
import threading

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from purser import migrations
from purser.broker import Broker, Denied
from purser.clock import VirtualClock
from purser.filestore import FileStore
from purser.journal import Journal
from purser.receiver import FakeReceiver
from purser.remote import person_message
from purser.snapshot import SnapshotError, restore, take, verify

from test_root_requests import CAPS, SCOPE

NOTES = "obj-notes"


def raw(key):
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def opened(state, vulns=()):
    b = Broker(FileStore(state / "store"), FakeReceiver(), VirtualClock(), Journal(),
               db_path=state / "broker.db", vulnerabilities=vulns)
    b.root_requests.caps = json.loads(json.dumps(CAPS))
    return b


class Gateway:
    """A stopped-and-started gateway's state directory, with a little of everything in it."""

    def __init__(self, tmp_path):
        self.tmp = tmp_path
        self.state = tmp_path / "service"
        self.state.mkdir(mode=0o700)
        (self.state / "service.json").write_text('{"locker": "file"}')
        (self.state / "tls").mkdir(mode=0o700)
        (self.state / "tls/cert.pem").write_text("cert")
        (self.state / "tls/key.pem").write_text("key")
        self.key = Ed25519PrivateKey.generate()
        self.b = b = opened(self.state)
        self.device = b.register_human("matt", raw(self.key))
        b.register_human("bob", raw(Ed25519PrivateKey.generate()))
        b.store.create(NOTES, b"notes v1")
        b.assign_owners("matt")
        b.register_session("agent", raw(Ed25519PrivateKey.generate()))
        self.root = b.issue_root("matt", ops={"read", "write", "send", "derive"}, objects={NOTES},
                                 recipients={"recipient@example.test", "other@example.test"},
                                 expires_in=3600, pools={"p": 5})
        self.worker = b.derive("matt", self.root, for_peer="agent", ops={"read", "send"},
                               objects={NOTES}, recipients={"recipient@example.test"}, expires_in=3000)

    def act(self, action, target, key=None):
        c = self.b.person_challenge("matt", action, target)
        signature = (key or self.key).sign(person_message("matt", c["nonce"], action, c["target"]))
        return self.b.person_act("matt", c["nonce"], signature)

    def snapshot(self, name="snap", **kw):
        return take(self.state, self.b.db, self.b.lock, self.tmp / name, clock=self.b.clock,
                    locker="file", **kw)

    def stop(self):
        self.b.db.close()

    def restore(self, name="snap", **kw):
        self.stop()
        result = restore(self.state, self.tmp / name, **kw)
        self.b = opened(self.state)
        return result


@pytest.fixture
def g(tmp_path):
    return Gateway(tmp_path)


def reason(fn, *args, **kwargs):
    with pytest.raises(Denied) as e:
        fn(*args, **kwargs)
    return e.value.reason


def rows(state, sql, args=()):
    with sqlite3.connect(state / "broker.db") as db:
        return db.execute(sql, args).fetchall()


# ---- what a snapshot holds ---------------------------------------------------------------

def test_a_snapshot_holds_the_database_the_store_the_certificate_and_the_lab_key(g):
    result = g.snapshot()
    manifest = verify(g.tmp / "snap")
    assert {"broker.db", "service.json", "tls/cert.pem", "tls/key.pem", "locker.kek"} <= set(manifest["files"])
    assert any(name.startswith("store/") for name in manifest["files"])
    assert manifest["schema"] == migrations.LATEST == result["schema"]
    assert manifest["state"] == str(g.state.resolve()) and manifest["locker"] == "file"
    assert oct((g.tmp / "snap").stat().st_mode & 0o777) == "0o700"
    assert all(oct(p.stat().st_mode & 0o777) == "0o600" for p in (g.tmp / "snap").rglob("*") if p.is_file())


def test_a_tpm_snapshot_holds_no_key_file(g):
    take(g.state, g.b.db, g.b.lock, g.tmp / "snap", clock=g.b.clock, locker="tpm")
    assert "locker.kek" not in verify(g.tmp / "snap")["files"]


def test_a_snapshot_is_never_written_over_anything_or_inside_the_state(g):
    (g.tmp / "taken").mkdir()
    with pytest.raises(SnapshotError, match="exists"):
        g.snapshot("taken")
    with pytest.raises(SnapshotError, match="inside_state"):
        take(g.state, g.b.db, g.b.lock, g.state / "snap", clock=g.b.clock, locker="file")
    with pytest.raises(SnapshotError, match="no_parent"):
        g.snapshot("missing/also-missing/snap")
    assert not (g.tmp / "missing").exists()


def test_the_snapshots_folder_is_made_on_a_new_install(g):
    """`~/.purser` is there but `~/.purser/snapshots` isn't, until the first snapshot or upgrade."""
    g.snapshot("snapshots/first")
    assert (g.tmp / "snapshots").stat().st_mode & 0o777 == 0o700
    verify(g.tmp / "snapshots" / "first")


@pytest.mark.parametrize("vulns", [(), ("snapshot_unlocked",)], ids=["real", "snapshot_unlocked"])
def test_a_write_racing_the_snapshot_lands_wholly_before_or_after_it(g, vulns):
    """Under the lock, a write waits for the snapshot; without it, the store gets ahead of the database."""
    wrote = threading.Event()

    def write():
        g.b.write("matt", g.root, NOTES, 1, b"notes v2", idem="w-1")
        wrote.set()

    def between():
        threading.Thread(target=write, daemon=True).start()
        wrote.wait(1.0)

    g.snapshot(between=between, vulns=vulns)
    wrote.wait(5)
    snap = g.tmp / "snap"
    stored = sorted(p.name for p in (snap / "store/objects").rglob("*") if p.is_file())
    with sqlite3.connect(snap / "broker.db") as db:
        written = db.execute("SELECT COUNT(*) FROM write_ops").fetchone()[0]
    versions = len([n for n in stored if n.endswith(".data")])
    assert (versions == 1 + written) != bool(vulns), (stored, written)


# ---- checking a snapshot -----------------------------------------------------------------

@pytest.mark.parametrize("vulns", [(), ("restore_unchecked_manifest",)], ids=["real", "restore_unchecked_manifest"])
def test_a_changed_snapshot_is_refused(g, vulns):
    g.snapshot()
    (g.tmp / "snap/tls/key.pem").write_text("someone else's key")
    if vulns:
        assert verify(g.tmp / "snap", vulns)["kind"] == "purser-snapshot"
    else:
        with pytest.raises(SnapshotError, match="changed"):
            verify(g.tmp / "snap")


def test_an_extra_or_missing_file_or_a_bad_manifest_is_refused(g):
    g.snapshot()
    snap = g.tmp / "snap"
    (snap / "extra").write_text("x")
    with pytest.raises(SnapshotError, match="changed"):
        verify(snap)
    (snap / "extra").unlink()
    os.symlink("/etc/passwd", snap / "extra")
    with pytest.raises(SnapshotError, match="changed"):
        verify(snap)
    (snap / "extra").unlink()
    manifest = json.loads((snap / "manifest.json").read_text())
    for bad in ({**manifest, "files": {**manifest["files"], "../escape": "00"}},
                {**manifest, "kind": "other"},
                {**manifest, "files": {k: v for k, v in manifest["files"].items() if k != "broker.db"}}):
        (snap / "manifest.json").write_text(json.dumps(bad))
        with pytest.raises(SnapshotError, match="bad_manifest"):
            verify(snap)
    (snap / "manifest.json").unlink()
    with pytest.raises(SnapshotError, match="no_manifest"):
        verify(snap)


def test_a_snapshot_from_a_newer_purser_is_refused(g):
    g.snapshot()
    snap = g.tmp / "snap"
    manifest = json.loads((snap / "manifest.json").read_text())
    (snap / "manifest.json").write_text(json.dumps({**manifest, "schema": migrations.LATEST + 1}))
    with pytest.raises(SnapshotError, match="newer_schema"):
        verify(snap)


# ---- the fence ---------------------------------------------------------------------------

def test_a_restore_ends_every_grant_and_everything_waiting(g):
    b = g.b
    aid = b.approval_request("agent", g.worker, "mail.send", {
        "to": ["other@example.test"], "subject": "s", "body": "b", "attachments": []})["approval"]
    invite = b.invite("matt", g.root, name="later-agent", ops=[], expires_in=600)
    rid = b.root_requests.request("agent", "matt", SCOPE, "r-1")["request"]
    nonce = b.person_challenge("matt", "revoke_root", b._grant_by_token(g.root).gid)["nonce"]
    g.snapshot()
    result = g.restore()
    assert result["ended"]["grants"] == 2 and result["aside"] and result["previous_lost"] is False
    b = g.b
    assert reason(b.read, "agent", g.worker, NOTES) == "restored"
    assert reason(b.read, "matt", g.root, NOTES) == "restored"
    assert rows(g.state, "SELECT status FROM approvals WHERE aid=?", (aid,)) == [("voided",)]
    assert reason(b.redeem_invite, invite["code"], os.urandom(32)) == "invite_closed"
    assert b.root_requests.status("agent", rid)["status"] == "expired"
    signature = g.key.sign(person_message("matt", nonce, "revoke_root", b._grant_by_token(g.root).gid))
    assert reason(b.person_act, "matt", nonce, signature) == "action_used"
    [entry] = [e for e in b.journal.entries if e["kind"] == "restored"]
    assert entry["epoch"] == 1 and entry["ended"]["grants"] == 2 and entry["previous_lost"] is False
    # People, devices and the agent's session stay: they can ask again.
    assert b.person_enrolled("matt") and rows(g.state, "SELECT peer FROM sessions") == [("agent",)]
    fresh = b.root_requests.request("agent", "matt", SCOPE, "r-2")["request"]
    assert b.root_requests.status("agent", fresh)["status"] == "pending"


def test_an_approved_but_unused_approval_is_voided(g):
    from purser import display
    from purser.remote import approval_message
    b = g.b
    aid = b.approval_request("agent", g.worker, "mail.send", {
        "to": ["other@example.test"], "subject": "s", "body": "b", "attachments": []})["approval"]
    row = b._approval(aid)
    digest = display.digest(b._display(row, b._grant(row["requester"])))
    signature = g.key.sign(approval_message(aid, row["op"], row["fingerprint"], digest, True))
    assert b.approval_decide("matt", g.root, aid, True, signature, digest)["status"] == "approved"
    g.snapshot()
    g.restore()
    assert rows(g.state, "SELECT status FROM approvals WHERE aid=?", (aid,)) == [("voided",)]


def test_grants_made_after_the_restore_are_not_restored(g):
    g.snapshot()
    g.restore()
    root = g.b.issue_root("matt", ops={"read"}, objects={NOTES}, expires_in=60, pools={})
    assert g.b.read("matt", root, NOTES)[1] == b"notes v1"
    g.b.revoke_grant(root)
    assert reason(g.b.read, "matt", root, NOTES) == "revoked"


def test_switch_a_restore_keeps_the_old_roots(g):
    g.snapshot()
    g.stop()
    restore(g.state, g.tmp / "snap", vulns=["restore_keeps_roots"])
    g.b = opened(g.state)
    assert g.b.read("agent", g.worker, NOTES)[1] == b"notes v1"


def test_switch_waiting_things_survive_the_restore(g):
    invite = g.b.invite("matt", g.root, name="later-agent", ops=[], expires_in=600)
    g.snapshot()
    g.stop()
    restore(g.state, g.tmp / "snap", vulns=["restore_no_epoch", "restore_keeps_roots"])
    g.b = opened(g.state)
    assert g.b.redeem_invite(invite["code"], os.urandom(32))["peer"] == "later-agent"


def test_a_waiting_recovery_is_cancelled(g):
    started = g.b.begin_enrollment("matt")
    g.snapshot()
    g.restore()
    assert rows(g.state, "SELECT status, closed_by FROM recoveries") == [("cancelled", "restore")]
    assert started["status"] != "open"


# ---- revocations carry forward -----------------------------------------------------------

def plant(state, sql, args=()):
    with sqlite3.connect(state / "broker.db") as db:
        db.execute(sql, args)


@pytest.mark.parametrize("vulns", [(), ("restore_forgets_revocations",)],
                         ids=["real", "restore_forgets_revocations"])
def test_revocations_made_since_the_snapshot_carry_forward(g, vulns):
    plant(g.state, "INSERT INTO object_shares VALUES ('s-1','obj-notes','matt','bob','read',0,NULL,0,NULL,0)")
    plant(g.state, "INSERT INTO locker_credentials VALUES ('http:https://api.example', 1, 0)")
    plant(g.state, "INSERT INTO push_subscriptions VALUES (?, 'matt', 'https://push.apple.com/x', X'00', X'00', 0)",
          (g.device,))
    g.b.register_session("other", raw(Ed25519PrivateKey.generate()))
    g.snapshot()
    # Since the snapshot: matt's device replaced, the agent's session cut off, another's key
    # replaced, a share and a credential revoked, notices switched off.
    new_key = Ed25519PrivateKey.generate()
    import base64
    g.act("replace_key", base64.b64encode(raw(new_key)).decode())
    g.b.revoke_session("agent")
    later_key = raw(Ed25519PrivateKey.generate())
    g.b.register_session("other", later_key)
    plant(g.state, "UPDATE object_shares SET revoked=1")
    plant(g.state, "UPDATE locker_credentials SET revoked=1")
    plant(g.state, "DELETE FROM push_subscriptions")
    g.stop()
    result = restore(g.state, g.tmp / "snap", vulns=vulns)
    g.b = opened(g.state)
    carried = not vulns
    assert (rows(g.state, "SELECT status FROM devices WHERE device=?", (g.device,)) == [("retired",)]) == carried
    assert (rows(g.state, "SELECT peer FROM sessions WHERE peer='agent'") == []) == carried
    assert (rows(g.state, "SELECT key FROM sessions WHERE peer='other'") == [(later_key,)]) == carried
    assert (rows(g.state, "SELECT revoked FROM object_shares") == [(1,)]) == carried
    assert (rows(g.state, "SELECT revoked FROM locker_credentials") == [(1,)]) == carried
    assert (rows(g.state, "SELECT COUNT(*) FROM push_subscriptions") == [(0,)]) == carried
    if carried:
        assert result["ended"]["devices"] == 1 and result["ended"]["sessions"] == 2


def test_a_device_revoked_since_cannot_sign_after_the_restore(g):
    g.snapshot()
    g.b.revoke_human_key("matt")
    g.restore()
    c = g.b.person_challenge("matt", "pair", "")
    signature = g.key.sign(person_message("matt", c["nonce"], "pair", ""))
    assert reason(g.b.person_act, "matt", c["nonce"], signature) == "bad_signature"


# ---- when a restore may run --------------------------------------------------------------

def test_a_restore_refuses_while_the_service_runs(g):
    import fcntl
    g.snapshot()
    fd = os.open(g.state / "service.lock", os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        with pytest.raises(SnapshotError, match="service_running"):
            restore(g.state, g.tmp / "snap")
    finally:
        os.close(fd)
    assert (g.state / "broker.db").exists() and not list(g.tmp.glob("service.before-restore-*"))


def test_the_replaced_state_is_kept_aside_whole(g):
    g.snapshot()
    g.b.store.create("obj-later", b"made after the snapshot")
    result = g.restore()
    aside = g.tmp / result["aside"].rsplit("/", 1)[1]
    assert (aside / "broker.db").exists() and (aside / "locker.kek").exists()
    assert rows(aside, "SELECT COUNT(*) FROM grants WHERE revoked=0") == [(2,)]  # untouched
    assert "obj-later" not in g.b.store.ids()


def test_previous_lost_is_only_for_a_state_that_is_gone_or_unreadable(g):
    g.snapshot()
    g.stop()
    with pytest.raises(SnapshotError, match="previous_readable"):
        restore(g.state, g.tmp / "snap", previous_lost=True)
    (g.state / "broker.db").write_bytes(b"not a database")
    with pytest.raises(SnapshotError, match="previous_unreadable"):
        restore(g.state, g.tmp / "snap")
    result = restore(g.state, g.tmp / "snap", previous_lost=True)
    assert result["previous_lost"] is True
    b = opened(g.state)
    assert b.restore_notice() == {"snapshot_utc": result["snapshot_utc"]}


def test_a_missing_state_needs_previous_lost(g):
    g.snapshot()
    g.stop()
    import shutil
    shutil.rmtree(g.state)
    with pytest.raises(SnapshotError, match="previous_unreadable"):
        restore(g.state, g.tmp / "snap")
    assert restore(g.state, g.tmp / "snap", previous_lost=True)["aside"] is None
    assert opened(g.state).restore_notice() is not None


def test_a_restore_with_its_previous_state_shows_no_notice(g):
    g.snapshot()
    g.restore()
    assert g.b.restore_notice() is None


def test_a_tpm_snapshot_restores_only_to_its_own_state_path(g):
    take(g.state, g.b.db, g.b.lock, g.tmp / "snap", clock=g.b.clock, locker="tpm")
    g.stop()
    with pytest.raises(SnapshotError, match="other_state"):
        restore(g.tmp / "elsewhere", g.tmp / "snap", previous_lost=True)


def test_a_second_restore_is_a_second_epoch(g):
    g.snapshot()
    g.restore()
    g.snapshot("snap2")
    assert g.restore("snap2")["epoch"] == 2
