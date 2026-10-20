"""Envelope encryption, independent file observations and named counterexamples."""
import base64
import json
from pathlib import Path
import secrets
import shutil
import sqlite3

import pytest

from purser.broker import Broker, Denied
from purser.clock import VirtualClock
from purser.journal import Journal
from purser.locker import FileBackend, Locked, TpmBackend
from purser.receiver import FakeReceiver
from purser.receiver import LostAck
from purser.store import VersionedStore
from test_http import Shop, api, body_of

SECRET = "Bearer synthetic-locker-value-34"

def broker(path, vulns=(), backend=None):
    return Broker(VersionedStore(), FakeReceiver(), VirtualClock(), Journal(), db_path=path,
                  vulnerabilities=vulns, locker_backend=backend)

@pytest.mark.parametrize("vulns", [(), ("locker_plaintext",)])
def test_database_contains_no_plaintext(tmp_path, vulns):
    path = tmp_path / "broker.db"
    b = broker(path, vulns)
    b.set_http_credential("https://test.invalid", "Authorization", SECRET)
    assert b._credential("https://test.invalid").value == SECRET
    assert b.db.execute("SELECT value FROM http_credentials").fetchone()[0] == ""
    b.db.close()
    assert (SECRET.encode() in path.read_bytes()) is bool(vulns)

@pytest.mark.parametrize("vulns", [(), ("locker_log_credential",)])
def test_credential_not_in_journal(tmp_path, vulns):
    b = broker(tmp_path / "broker.db", vulns)
    b.set_http_credential("https://test.invalid", "Authorization", SECRET)
    assert (SECRET in json.dumps(b.journal.entries)) is bool(vulns)

@pytest.mark.parametrize("vulns", [(), ("locker_open_key",)])
def test_file_backend_owner_only(tmp_path, vulns):
    b = broker(tmp_path / "broker.db", vulns)
    assert bool((tmp_path / "locker.kek").stat().st_mode & 0o077) is bool(vulns)
    assert b.locker.status()["available"]

@pytest.mark.parametrize("damage", ["missing", "wrong", "permissions", "wrapped"])
def test_missing_wrong_or_insecure_key_locks_without_reissuing(tmp_path, damage):
    path = tmp_path / "broker.db"
    b = broker(path)
    b.set_http_credential("https://test.invalid", "Authorization", SECRET)
    b.register_peer("agent")
    handle = b.issue_root("agent", ops={"http"}, endpoints={"POST https://test.invalid/x"},
                          expires_in=100, pools={"keep": 2})
    if damage == "wrapped":
        b.db.execute("UPDATE locker_key SET wrapped=randomblob(60)")
    b.db.close()
    key = tmp_path / "locker.kek"
    if damage == "missing": key.unlink()
    if damage == "wrong": key.write_bytes(secrets.token_bytes(32))
    if damage == "permissions": key.chmod(0o644)
    b = broker(path)
    b.register_peer("agent")
    assert not b.locker.status()["available"]
    with pytest.raises(Denied, match="locker_locked"):
        b.http_send("agent", handle, method="POST", url="https://test.invalid/x", idem="held")
    assert b.pool("keep").reserved == b.pool("keep").spent == 0
    assert not b.db.execute("SELECT 1 FROM sends").fetchone()
    if damage == "missing": assert not key.exists()

@pytest.mark.parametrize("vulns", [(), ("locker_ignore_revoked",)])
def test_revoked_credential_refuses_effect(api, vulns):
    shop = Shop(api, vulns)
    shop.b.revoke_http_credential(api.origin)
    if vulns:
        assert shop.call("/echo-auth")["status"] == "accepted"
    else:
        with pytest.raises(Denied, match="credential_revoked"):
            shop.call("/echo-auth")
    assert bool(api.log) is bool(vulns)

@pytest.mark.parametrize("vulns", [(), ("locker_skip_recheck",)])
def test_rotation_after_connect_blocks_handoff(api, vulns):
    shop = Shop(api, vulns)
    shop.b.on("send.connected", lambda _: shop.b.set_http_credential(
        api.origin, "Authorization", "Bearer synthetic-racing-rotation"))
    if vulns:
        assert shop.call("/echo-auth")["status"] == "accepted"
    else:
        with pytest.raises(Denied, match="credential_changed"):
            shop.call("/echo-auth")
    assert bool(api.log) is bool(vulns)
    assert shop.b.pool("policy:api").reserved == 0

def test_versions_retained_only_for_redaction(tmp_path):
    b = broker(tmp_path / "broker.db")
    b.set_http_credential("https://test.invalid", "Authorization", SECRET)
    b.set_http_credential("https://test.invalid", "Authorization", "Bearer synthetic-version-two")
    assert b.locker.metadata("http:https://test.invalid")["version"] == 2
    with pytest.raises(Locked, match="credential_changed"):
        b.locker.read("http:https://test.invalid", 1)
    assert b.locker.read("http:https://test.invalid", 1, redaction=True) == SECRET
    b.locker.revoke("http:https://test.invalid")
    assert b.locker.read("http:https://test.invalid", 1, redaction=True) == SECRET

@pytest.mark.parametrize("vulns", [(), ("redact_current_credential",)])
def test_cached_old_answer_after_rotation_uses_old_redaction(api, vulns):
    shop = Shop(api, vulns, idempotent=True)
    original = shop.b.http.transmit
    def lose(conn, req, credential, key):
        waiter = original(conn, req, credential, key)
        def wait():
            waiter()
            raise LostAck("synthetic lost reply")
        return wait
    shop.b.http.transmit = lose
    assert shop.call("/echo-auth")["status"] == "uncertain"
    old = api.log[0]["headers"]["authorization"]
    shop.b.http.transmit = original
    shop.b.set_http_credential(api.origin, "Authorization", "Bearer synthetic-rotated-value-34", True)
    assert shop.b.reconcile()[0]["status"] == "accepted"
    row = shop.b._http_exchange(shop.b.decision_for(shop.agent, "op-1"))
    shown = base64.b64decode(row["response"]["body"]).decode()
    assert (old in shown) is bool(vulns)
    assert len(api.effects()) == 1 and api.log[1]["replay"]

@pytest.mark.parametrize("era", ["step24", "step27", "step32", "step33"])
def test_migration_erases_active_plaintext_but_preserves_copy(tmp_path, era):
    source = Path(__file__).parent / "fixtures" / ("state-" + era)
    root = tmp_path / "state"
    shutil.copytree(source, root)
    path = root / "broker.db"
    b = broker(path)
    assert b._credential("https://api.example").value == "Bearer old-fixture-secret"
    copy = Path(b.schema["backup"])
    b.db.close()
    assert b"old-fixture-secret" not in path.read_bytes()
    assert b"old-fixture-secret" in copy.read_bytes()  # Never silently delete rollback copies.

def test_tpm_backend_round_trip_on_this_platform(tmp_path):
    helper = Path(__file__).resolve().parents[1] / "locker/purser-tpm.exe"
    if not helper.exists() or not shutil.which("wslpath") or not Path("/mnt/c/Windows/System32/cmd.exe").exists():
        pytest.skip("Windows TPM helper and WSL interop unavailable; explicit file backend tested")
    backend = TpmBackend(tmp_path, helper)
    raw = secrets.token_bytes(32)
    wrapped = backend.wrap(raw)
    assert len(wrapped) == 256 and backend.unwrap(wrapped) == raw
    assert TpmBackend(tmp_path, helper).unwrap(wrapped) == raw
    assert backend.wrap(raw) != wrapped  # Same non-exportable key, fresh OAEP padding.
