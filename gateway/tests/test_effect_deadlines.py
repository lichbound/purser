"""Effects that finish within a known time, and versions that survive a power cut.

HTTP and mail have two deadlines each: setting up, and sending plus the
reply. A server answering a byte or a line at a time can't stretch either,
so `hello` can tell clients how long an effect may take. The file store
syncs each version before `publish` returns.
"""

import os
import time

import pytest

from harness.http_service import Service
from purser import filestore
from purser.broker import Broker
from purser.clock import VirtualClock
from purser.filestore import FileStore
from purser.http_tool import HttpClient
from purser.journal import Journal
from purser.receiver import FakeReceiver
from purser.smtp import SmtpReceiver
from purser.store import VersionedStore
from test_smtp import config, office, send, server  # noqa: F401  (server is a fixture)


@pytest.fixture
def api():
    s = Service()
    yield s
    s.close()


@pytest.mark.parametrize("deadlines", [True, False], ids=["real", "no_effect_deadline"])
def test_a_reply_trickling_in_cant_outlast_the_deadline(api, deadlines):
    b = Broker(VersionedStore(), FakeReceiver(), VirtualClock(), Journal(),
               http_client=HttpClient(0.5, deadlines=deadlines))
    b.set_http_credential(api.origin, "Authorization", "synthetic-deadline-account")
    b.register_peer("agent")
    task = b.issue_root("agent", ops={"http"}, expires_in=600, pools={"policy:api": 3},
                        endpoints={f"POST {api.origin}/trickle"})
    started = time.monotonic()
    r = b.http_send("agent", task, method="POST", url=api.origin + "/trickle", headers={},
                    body=b"", idem="t-1")
    took = time.monotonic() - started
    if deadlines:  # within one phase deadline of answering: then it's uncertain
        assert r["status"] == "uncertain" and took < 1.5
        assert b.pool("policy:api").reserved == 1  # never refunded on a guess
    else:  # 20 bytes at 0.2 s each, each read inside the per-operation timeout
        assert r["status"] == "accepted" and took > 3.5


@pytest.mark.parametrize("deadlines", [True, False], ids=["real", "no_effect_deadline"])
def test_a_slow_mail_server_cant_stretch_setup_past_the_deadline(server, tmp_path, deadlines):
    b, task = office(server, tmp_path)
    b.receiver = SmtpReceiver(config(server, tmp_path), timeout=1.0, deadlines=deadlines)
    server.reply_delay = 0.15  # each line in time; a dozen of them before the message is not
    status = send(b, task)
    if deadlines:  # nothing of the message was sent: a clean failure
        assert status == "failed" and server.messages == []
        assert b.pool("policy:mail").reserved == 0
    else:
        assert status == "accepted" and len(server.messages) == 1


@pytest.mark.parametrize("deadlines", [True, False], ids=["real", "no_effect_deadline"])
def test_a_reply_to_the_message_trickling_in_cant_outlast_the_deadline(server, tmp_path, deadlines):
    b, task = office(server, tmp_path)
    b.receiver = SmtpReceiver(config(server, tmp_path), timeout=1.0, deadlines=deadlines)
    server.trickle_final = 0.2  # "250 queued", a byte every 0.2 s: 2.4 s in all
    status = send(b, task)
    assert len(server.messages) == 1  # it did arrive
    # Within the deadline the reply is incomplete: uncertain, and the budget stays held.
    assert status == ("uncertain" if deadlines else "accepted")


def test_clients_are_told_twice_the_timeout():
    assert HttpClient(7.0).effect_seconds == 14.0


# ---- durable versions -------------------------------------------------------------

def recording(monkeypatch):
    events = []
    real_fsync, real_replace = os.fsync, os.replace

    def fsync(fd):
        events.append(("fsync", os.path.basename(os.readlink(f"/proc/self/fd/{fd}"))))
        real_fsync(fd)

    def replace(src, dst):
        events.append(("replace", os.path.basename(str(src)), os.path.basename(str(dst))))
        real_replace(src, dst)

    monkeypatch.setattr(filestore.os, "fsync", fsync)
    monkeypatch.setattr(filestore.os, "replace", replace)
    return events


def test_a_new_object_and_a_new_name_are_synced_too(tmp_path, monkeypatch):
    store = FileStore(tmp_path)
    events = recording(monkeypatch)
    store.create("doc", b"v1", name="report")
    # The object's directory entry, before its first version lands in it...
    assert events.index(("fsync", "objects")) < events.index(("replace", ".1.data.tmp", "1.data"))
    # ...and the names file, renamed into place and then its directory synced.
    i = events.index(("replace", "names.json.tmp", "names.json"))
    assert ("fsync", "names.json.tmp") in events[:i]
    assert ("fsync", tmp_path.name) in events[i:]


def test_the_gateway_builds_a_durable_store(tmp_path):
    from purser.broker_server import gateway_store
    assert gateway_store(tmp_path).durable and not gateway_store(tmp_path, ("no_fsync",)).durable


@pytest.mark.parametrize("durable", [True, False], ids=["real", "no_fsync"])
def test_a_version_is_on_disk_before_publish_returns(tmp_path, monkeypatch, durable):
    store = FileStore(tmp_path, durable=durable)
    store.create("doc", b"v1")
    events = []
    real_fsync, real_replace = os.fsync, os.replace

    def fsync(fd):
        events.append(("fsync", os.path.basename(os.readlink(f"/proc/self/fd/{fd}"))))
        real_fsync(fd)

    def replace(src, dst):
        events.append(("replace", os.path.basename(str(src)), os.path.basename(str(dst))))
        real_replace(src, dst)

    monkeypatch.setattr(filestore.os, "fsync", fsync)
    monkeypatch.setattr(filestore.os, "replace", replace)
    store.publish("doc", b"v2", {"decision": "d-1"})
    synced = [e[1] for e in events if e[0] == "fsync"]
    if not durable:
        assert synced == []
        return
    # Each file's contents are synced before it's renamed into place...
    for i, e in enumerate(events):
        if e[0] == "replace":
            assert ("fsync", e[1]) in events[:i]
    # ...and the directory after the last rename, so the renames themselves survive.
    assert events[-1] == ("fsync", "doc")
    assert store.latest("doc").data == b"v2"
