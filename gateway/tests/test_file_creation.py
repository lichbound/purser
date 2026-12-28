"""D32-C5: an agent adds files to the one mapped folder its person signed for (step 68).

Outcomes are checked on the real files and in the store. Every protection runs against
the real build and against the switch that removes it.
"""
import copy
import os
import stat

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from purser import display
from purser.broker import Broker, Denied
from purser.clock import VirtualClock
from purser.filestore import FileStore
from purser.journal import Journal
from purser.receiver import FakeReceiver
from purser.remote import root_message

CAPS = {"ops": ["read", "write", "derive"], "max_seconds": 3600, "budgets": {}}
FOLDER = "proj:src/"


class Office:
    def __init__(self, tmp_path, vulns=(), keys=None):
        self.tmp, self.root, self.vulns = tmp_path, tmp_path / "project", vulns
        if keys is None:
            (self.root / "src").mkdir(parents=True)
            (self.root / "notes.md").write_bytes(b"# Notes\n")
            (self.root / "src" / "app.py").write_bytes(b"print('hi')\n")
        self.keys = keys or {n: Ed25519PrivateKey.generate() for n in ("matt", "bob")}
        self.b = b = Broker(FileStore(tmp_path / "store"), FakeReceiver(), VirtualClock(), Journal(),
                            db_path=tmp_path / "broker.db", vulnerabilities=vulns)
        if keys is None:
            for n, key in self.keys.items():
                b.register_human(n, key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
            with b.lock:
                b.mounts.add("proj", str(self.root), "matt")
        for peer in ("agent", "helper"):
            b.register_peer(peer)
        b.root_requests.caps = copy.deepcopy(CAPS)
        self.n = 0

    def ask(self, creates=None, person="matt", **scope):
        self.n += 1
        full = {"ops": ["read", "write"], "objects": [], "budget": 0, "expires_in": 600,
                "creates": creates or {"folder": FOLDER, "max": 3}, **scope}
        return self.b.root_requests.request("agent", person, full, f"ask-{self.n}")["request"]

    def grant(self, person="matt", **kw):
        rid = self.ask(person=person, **kw)
        value = self.b.root_requests.row(person, rid, person=True)
        digest = display.digest(value["display"])
        self.b.root_requests.decide(person, rid, True, digest, self.keys[person].sign(
            root_message(rid, value["fingerprint"], digest, True)))
        return self.b.root_requests.status("agent", rid)["handle"]

    def left(self, h):
        return self.b.describe("agent", h)["creates"]["left"]


def reason(fn):
    with pytest.raises(Denied) as exc:
        fn()
    return exc.value.code, exc.value.reason


def temps(root):
    return [p for p in root.rglob(".purser-*")]


def test_a_new_file_is_real_owned_and_part_of_the_grant(tmp_path):
    o = Office(tmp_path)
    b, h = o.b, o.grant(objects=["proj:notes.md"], writes=[])
    assert b.create("agent", h, "proj:src/ui/menu.gd", b"extends Node\n", "c1") == 1
    made = o.root / "src" / "ui" / "menu.gd"
    assert made.read_bytes() == b"extends Node\n" and stat.S_IMODE(made.stat().st_mode) == 0o644
    assert not temps(o.root) and made.stat().st_nlink == 1
    assert b.objects.owner("proj:src/ui/menu.gd") == "matt"
    assert b.read("agent", h, "proj:src/ui/menu.gd") == (1, b"extends Node\n")
    assert b.write("agent", h, "proj:src/ui/menu.gd", 1, b"extends Control\n") == 2
    assert made.read_bytes() == b"extends Control\n"
    first = b.store.get("proj:src/ui/menu.gd", 1)
    assert first.attribution["holders"] == ["matt", "agent"] and first.attribution["decision"]
    assert reason(lambda: b.write("agent", h, "proj:notes.md", 1, b"x")) == ("denied", "out_of_scope")
    d = b.describe("agent", h)
    assert d["creates"] == {"folder": FOLDER, "left": 2} and "proj:src/ui/menu.gd" in d["objects"]
    with b.lock:
        assert b.mounts.sync("proj") == {"mount": "proj", "added": [], "changed": []}


@pytest.mark.parametrize("vulns", [(), ("create_any_path",)])
@pytest.mark.parametrize("ref", ["proj:top.md", "proj:srcs/x.py"])
def test_only_in_the_signed_folder(tmp_path, vulns, ref):
    o = Office(tmp_path, vulns)
    make = lambda: o.b.create("agent", o.grant(), ref, b"x", "c1")
    if vulns:
        assert make() == 1 and (o.root / ref[5:]).exists()
    else:
        assert reason(make) == ("denied", "out_of_scope")
        assert not (o.root / ref[5:]).exists()


@pytest.mark.parametrize("ref", ["proj:src/../notes2.md", "proj:src/.env", "proj:src/.git/config", "proj:src/",
                                 "proj:src//a", "proj:src/a/", "proj:src/a\n", "proj:src/" + "d/" * 20 + "x"])
def test_a_bad_or_hidden_name_makes_nothing(tmp_path, ref):
    o = Office(tmp_path)
    before = sorted(o.root.rglob("*"))
    assert reason(lambda: o.b.create("agent", o.grant(), ref, b"x", "c1")) == ("malformed", "bad_path")
    assert sorted(o.root.rglob("*")) == before


def test_a_whole_mount_can_be_the_folder(tmp_path):
    o = Office(tmp_path)
    h = o.grant(creates={"folder": "proj:", "max": 1})
    assert o.b.create("agent", h, "proj:top.md", b"x", "c1") == 1
    assert reason(lambda: o.b.create("agent", h, "other:top.md", b"x", "c2")) == ("denied", "out_of_scope")


@pytest.mark.parametrize("vulns", [(), ("create_overwrite",)])
@pytest.mark.parametrize("when", ["before", "racing"])
def test_nothing_is_ever_replaced(tmp_path, vulns, when):
    """An unmapped file already has the name, or gets it just before the agent's file would."""
    o = Office(tmp_path, vulns)
    h, mine = o.grant(), o.root / "src" / "new.py"
    if when == "before":
        mine.write_bytes(b"typed by a person\n")
    else:
        o.b.on("create.intent", lambda _: mine.write_bytes(b"typed by a person\n"))
    make = lambda: o.b.create("agent", h, "proj:src/new.py", b"the agent's\n", "c1")
    if vulns:
        assert make() == 1 and mine.read_bytes() == b"the agent's\n"
        return
    assert reason(make) == ("conflict", "exists")
    assert mine.read_bytes() == b"typed by a person\n" and not temps(o.root)
    assert o.left(h) == 3  # nothing was made, so nothing was counted
    assert "proj:src/new.py" not in o.b.describe("agent", h)["objects"]


def test_a_mapped_file_a_link_and_a_directory_are_taken_names(tmp_path):
    o = Office(tmp_path)
    h = o.grant()
    (o.root / "src" / "link").symlink_to(tmp_path / "nowhere")
    (o.root / "src" / "dir").mkdir()
    for name in ("app.py", "link", "dir"):
        assert reason(lambda: o.b.create("agent", h, f"proj:src/{name}", b"x", name)) == ("conflict", "exists")
    assert not (tmp_path / "nowhere").exists() and (o.root / "src" / "app.py").read_bytes() == b"print('hi')\n"


@pytest.mark.parametrize("vulns", [(), ("mount_follow_symlinks",)])
def test_a_linked_directory_is_not_entered(tmp_path, vulns):
    o = Office(tmp_path, vulns)
    (tmp_path / "outside").mkdir()
    (o.root / "src" / "away").symlink_to(tmp_path / "outside")
    h = o.grant()
    make = lambda: o.b.create("agent", h, "proj:src/away/x.py", b"x", "c1")
    if vulns:
        assert make() == 1 and (tmp_path / "outside" / "x.py").exists()
        return
    assert reason(make) == ("unavailable", "file_unavailable")
    assert not list((tmp_path / "outside").iterdir()) and o.left(h) == 3


@pytest.mark.parametrize("vulns", [(), ("create_uncounted",)])
def test_the_count_is_shared_by_the_persons_root_and_the_agent(tmp_path, vulns):
    o = Office(tmp_path, vulns)
    h = o.grant(creates={"folder": FOLDER, "max": 2})
    root = next(g["handle"] for g in o.b.root_requests.mine("matt")["grants"])
    assert o.b.create("agent", h, "proj:src/a.py", b"a", "a") == 1
    assert o.b.create("matt", root, "proj:src/b.py", b"b", "b") == 1
    third = lambda: o.b.create("agent", h, "proj:src/c.py", b"c", "c")
    if vulns:
        assert third() == 1
        return
    assert reason(third) == ("denied", "create_budget_exhausted")
    assert not (o.root / "src" / "c.py").exists()
    assert o.b.create("agent", h, "proj:src/a.py", b"a", "a") == 1  # a repeat isn't a new file
    assert reason(lambda: o.b.read("agent", h, "proj:src/b.py")) == ("denied", "out_of_scope")  # the root's own


def test_the_count_is_held_while_a_file_is_being_made(tmp_path):
    o = Office(tmp_path)
    h = o.grant(creates={"folder": FOLDER, "max": 1})
    seen = []

    def during(_):
        if not seen:
            seen.append(None)
            for ref in ("proj:src/b.py", "proj:src/a.py"):  # another file, then the same one
                seen.append(reason(lambda: o.b.create("agent", h, ref, b"b", "x" + ref[-4:-3])))
            with o.b.lock:
                seen.append(o.b.mounts.sync("proj")["added"])
    o.b.on("create.placed", during)
    assert o.b.create("agent", h, "proj:src/a.py", b"a", "a") == 1
    assert seen[1:] == [("denied", "create_budget_exhausted"), ("conflict", "exists"), []]
    assert o.b.store.get("proj:src/a.py", 1).attribution["decision"]


def test_an_operation_id_acts_once(tmp_path):
    o = Office(tmp_path)
    h = o.grant()
    make = lambda data=b"a", ref="proj:src/a.py": o.b.create("agent", h, ref, data, "same")
    assert make() == make() == 1 and o.left(h) == 2
    assert reason(lambda: make(b"b")) == ("conflict", "replay_mismatch")
    assert reason(lambda: make(ref="proj:src/b.py")) == ("conflict", "replay_mismatch")


@pytest.mark.parametrize("vulns", [(), ("no_commit_recheck",)])
def test_a_grant_ended_while_waiting_makes_nothing(tmp_path, vulns):
    o = Office(tmp_path, vulns)
    h = o.grant()
    o.b.on("create.admitted", lambda _: o.b.revoke_grant(h))
    make = lambda: o.b.create("agent", h, "proj:src/a.py", b"a", "a")
    if vulns:
        assert make() == 1
        return
    assert reason(make) == ("denied", "revoked")
    assert not (o.root / "src" / "a.py").exists()


@pytest.mark.parametrize("vulns", [(), ("create_unowned_folder",)])
def test_only_the_folders_owner_can_allow_it(tmp_path, vulns):
    o = Office(tmp_path, vulns)
    if vulns:
        assert o.b.create("agent", o.grant(person="bob"), "proj:src/a.py", b"a", "a") == 1
        assert o.b.objects.owner("proj:src/a.py") == "bob"  # in matt's folder
        return
    unowned = reason(lambda: o.ask(person="bob"))
    assert unowned == reason(lambda: o.ask(person="bob", creates={"folder": "nosuch:", "max": 1}))
    assert unowned == ("denied", "out_of_scope")


@pytest.mark.parametrize("creates", [{}, {"folder": FOLDER}, {"folder": "proj:src", "max": 1}, {"folder": "proj", "max": 1},
                                     {"folder": "proj:../", "max": 1}, {"folder": "proj:.git/", "max": 1},
                                     {"folder": FOLDER, "max": 0}, {"folder": FOLDER, "max": 201},
                                     {"folder": FOLDER, "max": True}, {"folder": [], "max": 1}, [], None,
                                     {"folder": FOLDER, "max": 1, "more": 1}])
def test_a_malformed_folder_or_count_is_refused(tmp_path, creates):
    o = Office(tmp_path)
    scope = {"ops": ["read", "write"], "objects": [], "budget": 0, "expires_in": 60, "creates": creates}
    assert reason(lambda: o.b.root_requests.request("agent", "matt", scope, "x")) == ("malformed", "schema")


def test_it_needs_the_write_operation(tmp_path):
    assert reason(lambda: Office(tmp_path).ask(ops=["read"])) == ("malformed", "schema")


def test_other_grants_gain_nothing(tmp_path):
    o = Office(tmp_path)
    b = o.b
    h = o.grant(ops=["read", "write", "derive"], objects=["proj:src/app.py"])
    other = o.grant(objects=["proj:notes.md"], creates={"folder": "proj:docs/", "max": 1})
    child = b.derive("agent", h, for_peer="helper", ops={"read", "write"}, objects={"proj:src/app.py"}, expires_in=60)
    assert reason(lambda: b.create("helper", child, "proj:src/h.py", b"h", "h")) == ("denied", "out_of_scope")
    assert b.create("agent", h, "proj:src/a.py", b"a", "a") == 1
    assert reason(lambda: b.read("helper", child, "proj:src/a.py")) == ("denied", "out_of_scope")
    assert reason(lambda: b.read("agent", other, "proj:src/a.py")) == ("denied", "out_of_scope")
    later = b.derive("agent", h, for_peer="helper", ops={"read"}, objects={"proj:src/a.py"}, expires_in=60)
    assert b.read("helper", later, "proj:src/a.py") == (1, b"a")
    plain = b.issue_root("agent", ops={"write"}, objects={"proj:notes.md"}, expires_in=60)
    assert reason(lambda: b.create("agent", plain, "proj:src/z.py", b"z", "z")) == ("denied", "out_of_scope")


def test_the_person_reads_the_folder_and_the_count(tmp_path):
    o = Office(tmp_path)
    text = o.b.root_requests.show("matt", o.ask())["display"]
    assert "creates: at most 3 new files, only in proj:src/ and folders inside it" in text
    assert "No existing file is replaced." in text
    scope = {"ops": ["write"], "objects": [], "writes": None, "pins": {}, "recipients": [], "accounts": [],
             "budget": 0, "expires_in": 3600, "creates": {"folder": FOLDER, "max": 3}}
    assert "Add files: at most 3, only in proj:src/" in display.first_access(scope)
    assert o.b.root_requests.first_access_choices("matt")["folders"] == ["proj:", FOLDER]
    assert o.b.root_requests.first_access_choices("bob")["folders"] == []


@pytest.mark.parametrize("vulns", [(), ("mount_no_recovery",)])
@pytest.mark.parametrize("where", ["placed", "store_dir", "stored"])
def test_a_crash_after_the_file_is_in_place(tmp_path, vulns, where):
    o = Office(tmp_path, vulns)
    b, h = o.b, o.grant()

    def cut(*a, **kw):
        raise RuntimeError("power cut")
    if where == "placed":
        b.on("create.placed", cut)
    elif where == "store_dir":  # its directory made, its version not
        b.store._write_version = cut
    else:
        b.mounts.record_created = cut
    with pytest.raises(RuntimeError):
        b.create("agent", h, "proj:src/a.py", b"a\n", "a")
    again = Office(tmp_path, vulns, keys=o.keys)
    b = again.b
    (made,) = b.recover()
    if vulns:
        assert made["status"] == "not_published" and (o.root / "src" / "a.py").exists()  # made, but denied
        return
    assert made["status"] == "published" and b.recover() == []
    assert again.left(h) == 2 and b._pool(b._creates(b._grant_by_token(h))[1]).reserved == 0
    assert b.create("agent", h, "proj:src/a.py", b"a\n", "a") == 1  # the retry learns it happened
    assert b.read("agent", h, "proj:src/a.py") == (1, b"a\n") and b.objects.owner("proj:src/a.py") == "matt"
    assert b.store.latest("proj:src/a.py").number == 1


def test_a_crash_before_the_file_is_in_place(tmp_path):
    o = Office(tmp_path)

    def cut(_):
        raise RuntimeError("power cut")
    h = o.grant()
    o.b.on("create.intent", cut)
    with pytest.raises(RuntimeError):
        o.b.create("agent", h, "proj:src/a.py", b"a\n", "a")
    assert o.left(h) == 2  # held until it's known
    again = Office(tmp_path, keys=o.keys)
    (o.root / "src" / "a.py").write_bytes(b"typed by a person after the crash\n")
    (made,) = again.b.recover()
    assert made["status"] == "not_published" and again.left(h) == 3
    assert reason(lambda: again.b.read("agent", h, "proj:src/a.py")) == ("denied", "out_of_scope")
    assert reason(lambda: again.b.create("agent", h, "proj:src/a.py", b"a\n", "a")) == ("conflict", "exists")


def test_a_full_mount_takes_no_more(tmp_path, monkeypatch):
    from purser import mounts
    o = Office(tmp_path)
    h = o.grant()
    monkeypatch.setattr(mounts, "MAX_FILES", 2)
    assert reason(lambda: o.b.create("agent", h, "proj:src/a.py", b"a", "a")) == ("unavailable", "too_many_files")


def test_a_read_only_directory_is_a_plain_refusal(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("root ignores directory modes")
    o = Office(tmp_path)
    h = o.grant()
    (o.root / "src").chmod(0o555)
    try:
        assert reason(lambda: o.b.create("agent", h, "proj:src/a.py", b"a", "a")) == ("unavailable", "file_unavailable")
    finally:
        (o.root / "src").chmod(0o755)
    assert o.left(h) == 3
