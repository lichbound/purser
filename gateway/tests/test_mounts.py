"""D32-C3: a real directory mapped as documents (step 45).

Outcomes are checked on the real files themselves and in the durable store,
not through what the broker says. Every protection runs against the real build
and against the switch that removes it.
"""
import os
import stat

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from purser.broker import Broker, Denied
from purser.clock import VirtualClock
from purser.filestore import FileStore
from purser.journal import Journal
from purser.receiver import FakeReceiver


def project(tmp_path):
    root = tmp_path / "project"
    (root / "src").mkdir(parents=True)
    (root / ".git").mkdir()
    (root / "notes.md").write_bytes(b"# Notes\n")
    (root / "src" / "app.py").write_bytes(b"print('hi')\n")
    (root / "src" / "app.py").chmod(0o640)
    (root / ".env").write_bytes(b"SECRET=1\n")
    (root / ".git" / "config").write_bytes(b"[core]\n")
    secret = tmp_path / "outside.txt"
    secret.write_bytes(b"outside the mount\n")
    (root / "link-out").symlink_to(secret)
    return root, secret


def office(tmp_path, vulns=()):
    root, secret = project(tmp_path)
    b = Broker(FileStore(tmp_path / "store"), FakeReceiver(), VirtualClock(), Journal(),
               db_path=tmp_path / "broker.db", vulnerabilities=vulns)
    key = Ed25519PrivateKey.generate()
    b.register_human("matt", key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    b.register_peer("agent")
    with b.lock:
        added = b.mounts.add("proj", str(root), "matt")["added"]
    return b, root, secret, added


def handle(b, objects=("proj:notes.md", "proj:src/app.py"), ops=("read", "write")):
    return b.issue_root("agent", ops=set(ops), objects=set(objects), expires_in=600)


def reason(fn):
    with pytest.raises(Denied) as exc:
        fn()
    return exc.value.code, exc.value.reason


def test_plain_files_become_owned_documents(tmp_path):
    b, root, _, added = office(tmp_path)
    assert added == ["proj:notes.md", "proj:src/app.py"]
    assert {"proj:notes.md", "proj:src/app.py"} <= set(b.store.ids())  # "/" survives the file store
    assert all(b.objects.owner(o) == "matt" for o in added)
    v = b.store.latest("proj:src/app.py")
    assert v.data == b"print('hi')\n" and v.attribution["origin"] == "mount"
    assert b.read("agent", handle(b), "proj:src/app.py") == (1, b"print('hi')\n")
    with b.lock:
        assert b.mounts.views() == [{"mount": "proj", "path": str(root), "owner": "matt", "files": 2}]


@pytest.mark.parametrize("vulns", [(), ("mount_hidden_files",)])
def test_hidden_files_are_never_mapped(tmp_path, vulns):
    _, _, _, added = office(tmp_path, vulns)
    assert ("proj:.env" in added) is bool(vulns)


@pytest.mark.parametrize("vulns", [(), ("mount_follow_symlinks",)])
def test_a_link_is_never_followed(tmp_path, vulns):
    b, root, secret, added = office(tmp_path, vulns)
    assert ("proj:link-out" in added) is bool(vulns)
    (root / "notes.md").unlink()
    (root / "notes.md").symlink_to(secret)  # swapped for a link after mapping
    read = lambda: b.read("agent", handle(b), "proj:notes.md")
    if vulns:
        assert read()[1] == b"outside the mount\n"
    else:
        assert reason(read) == ("unavailable", "file_unavailable")


@pytest.mark.parametrize("vulns", [(), ("mount_unattributed_edit",)])
def test_an_outside_edit_is_its_own_version(tmp_path, vulns):
    b, root, _, _ = office(tmp_path, vulns)
    (root / "notes.md").write_bytes(b"# Notes\nedited in an editor\n")
    got = b.read("agent", handle(b), "proj:notes.md")
    if vulns:
        assert got == (1, b"# Notes\n")  # stale, and the edit is missing from history
        return
    assert got == (2, b"# Notes\nedited in an editor\n")
    assert b.store.latest("proj:notes.md").attribution["origin"] == "changed outside Purser"
    write = lambda: b.write("agent", handle(b), "proj:notes.md", 1, b"based on the old text")
    assert reason(write) == ("conflict", "version")  # it hadn't seen the edit
    assert (root / "notes.md").read_bytes() == b"# Notes\nedited in an editor\n"


def test_a_write_replaces_the_file_and_keeps_the_prior_version(tmp_path):
    b, root, _, _ = office(tmp_path)
    h = handle(b)
    assert b.write("agent", h, "proj:src/app.py", 1, b"print('hello')\n") == 2
    assert (root / "src" / "app.py").read_bytes() == b"print('hello')\n"
    assert stat.S_IMODE(os.stat(root / "src" / "app.py").st_mode) == 0o640  # mode kept
    old, new = b.store.history("proj:src/app.py")
    assert old.data == b"print('hi')\n" and new.attribution["decision"]
    assert not [p for p in (root / "src").iterdir() if p.name.startswith(".purser-")]  # no temp left
    assert reason(lambda: b.write("agent", h, "proj:new.txt", 1, b"x")) == ("denied", "out_of_scope")
    created = b.issue_root("agent", ops={"write"}, objects={"proj:new.txt"}, expires_in=60)
    assert reason(lambda: b.write("agent", created, "proj:new.txt", 1, b"x")) == ("denied", "out_of_scope")
    assert not (root / "new.txt").exists()  # agents can't create files


@pytest.mark.parametrize("vulns", [(), ("mount_blind_overwrite",)])
def test_an_edit_racing_a_write_is_never_overwritten(tmp_path, vulns):
    b, root, _, _ = office(tmp_path, vulns)
    b.on("write.intent", lambda _: (root / "notes.md").write_bytes(b"typed in an editor just now\n"))
    write = lambda: b.write("agent", handle(b), "proj:notes.md", 1, b"the agent's text\n")
    if vulns:
        assert write() == 2
        assert (root / "notes.md").read_bytes() == b"the agent's text\n"  # the person's edit is gone
        return
    assert reason(write) == ("conflict", "file_changed")
    assert (root / "notes.md").read_bytes() == b"typed in an editor just now\n"
    outcome = next(e for e in reversed(b.journal.entries) if e["kind"] == "outcome")
    assert outcome["status"] == "not_published"
    assert b.read("agent", handle(b), "proj:notes.md")[1] == b"typed in an editor just now\n"  # recorded next


@pytest.mark.parametrize("vulns", [(), ("mount_no_recovery",)])
def test_a_crash_between_file_and_store_is_attributed(tmp_path, vulns):
    b, root, _, _ = office(tmp_path, vulns)
    real_publish = b.store.publish

    def crash(*a, **kw):
        b.store.publish = real_publish
        raise RuntimeError("power cut")
    b.store.publish = crash
    with pytest.raises(RuntimeError):
        b.write("agent", handle(b), "proj:notes.md", 1, b"written before the crash\n")
    assert (root / "notes.md").read_bytes() == b"written before the crash\n"
    (made,) = b.recover()
    latest = b.store.latest("proj:notes.md")
    if vulns:
        assert made["status"] == "not_published"
        # The file holds the agent's text, but the record says nothing changed: the write is lost.
        assert b.read("agent", handle(b), "proj:notes.md") == (1, b"# Notes\n")
        return
    assert made["status"] == "published"
    assert latest.data == b"written before the crash\n" and latest.attribution["decision"] == made["decision"]
    assert b.read("agent", handle(b), "proj:notes.md")[0] == 2  # no spurious outside edit


def test_mapping_needs_a_real_directory_and_an_enrolled_owner(tmp_path):
    b, root, _, _ = office(tmp_path)
    (tmp_path / "linked").symlink_to(root)
    with b.lock:
        for name, path, owner in [("proj", str(root), "matt"), ("rel", "project", "matt"),
                                  ("linked", str(tmp_path / "linked"), "matt"),
                                  ("nobody", str(root), "agent"), ("Bad Name", str(root), "matt")]:
            with pytest.raises(ValueError):
                b.mounts.add(name, path, owner)


def test_sync_imports_new_files_and_survives_a_restart(tmp_path):
    b, root, _, _ = office(tmp_path)
    (root / "src" / "new.py").write_bytes(b"x = 1\n")
    (root / "notes.md").write_bytes(b"changed\n")
    with b.lock:
        result = b.mounts.sync("proj")
    assert result == {"mount": "proj", "added": ["proj:src/new.py"], "changed": ["proj:notes.md"]}
    again = Broker(FileStore(tmp_path / "store"), FakeReceiver(), VirtualClock(), Journal(),
                   db_path=tmp_path / "broker.db")
    again.register_peer("agent")
    h = again.issue_root("agent", ops={"read"}, objects={"proj:src/new.py"}, expires_in=60)
    assert again.read("agent", h, "proj:src/new.py") == (1, b"x = 1\n")


def test_a_crash_before_the_file_is_replaced_publishes_nothing(tmp_path):
    b, root, _, _ = office(tmp_path)
    real_apply = b.mounts.apply

    def crash(*a, **kw):
        b.mounts.apply = real_apply
        raise RuntimeError("power cut")
    b.mounts.apply = crash
    with pytest.raises(RuntimeError):
        b.write("agent", handle(b), "proj:notes.md", 1, b"never reached the disk\n")
    (made,) = b.recover()
    assert made["status"] == "not_published"  # the file still holds the old text
    assert b.store.latest("proj:notes.md").number == 1
    assert (root / "notes.md").read_bytes() == b"# Notes\n"


def test_an_edit_seen_only_at_write_time_is_a_version_conflict(tmp_path):
    b, root, _, _ = office(tmp_path)
    (root / "notes.md").write_bytes(b"edited, never read by the agent\n")
    write = lambda: b.write("agent", handle(b), "proj:notes.md", 1, b"the agent's text\n")
    assert reason(write) == ("conflict", "version")  # recorded first, then refused by version
    assert b.store.latest("proj:notes.md").attribution["origin"] == "changed outside Purser"


def test_only_plain_files_are_read(tmp_path):
    b, root, _, _ = office(tmp_path)
    (root / "notes.md").unlink()
    os.mkfifo(root / "notes.md")  # swapped for a pipe after mapping
    assert reason(lambda: b.read("agent", handle(b), "proj:notes.md")) == ("unavailable", "file_unavailable")
    assert b.store.latest("proj:notes.md").number == 1


def test_a_link_anywhere_in_the_mount_path_or_a_bad_owner_registers_nothing(tmp_path):
    b, root, _, _ = office(tmp_path)
    (tmp_path / "via").symlink_to(tmp_path)
    with b.lock:
        with pytest.raises(ValueError):
            b.mounts.add("via", str(tmp_path / "via" / "project"), "matt")  # a link in a parent
        with pytest.raises(ValueError):
            b.mounts.add("nobody", str(root), "agent")
        assert [m["mount"] for m in b.mounts.views()] == ["proj"]
