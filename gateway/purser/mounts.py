"""D32-C3: real directories mapped as documents (step 45).

An operator maps a directory under a name; every regular file under it becomes
a document `name:relative/path`, owned by the person named for the mount (D31).
Grants, envelopes, budgets and attribution then work on those files as on any
document.

**Reaching a file.** Every path is walked one component at a time from a
directory descriptor, with `O_NOFOLLOW`, so a symlink anywhere in the path, a
`..`, a hidden name, or a non-regular file is refused rather than followed. A
file is never reached by a path string the kernel resolves for us.

**Outside edits.** Before each read or write the file's current content is
compared with the latest version Purser holds. A difference is recorded as its
own version, attributed to "changed outside Purser", so the history stays
complete and a write that expected the earlier content conflicts.

**Writes (D32-C3(2)).** A write replaces the real file atomically, only while
it still holds exactly the content of the version the write expected. The
previous content stays in the store as a version. The real file is replaced
before the store version is published; the write's durable intent records the
new content's SHA-256, so a crash between the two is settled by recovery: if
the file holds exactly that content, the version is published under the
original decision; otherwise nothing was written.

Agents can't create, rename or delete files in this step.
"""
from __future__ import annotations

import hashlib
import os
import re
import secrets
import stat

NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
PART = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._ +=,@-]{0,127}")
MAX_FILE = 10 * 1024 * 1024
MAX_FILES = 10_000
MAX_DEPTH = 16
VULNERABILITIES = frozenset({
    "mount_follow_symlinks",    # a symlink in a mapped path is followed
    "mount_hidden_files",       # hidden files and directories are mapped too
    "mount_blind_overwrite",    # a write replaces the file without checking it still holds the expected content
    "mount_unattributed_edit",  # an outside edit is not recorded as its own version
    "mount_no_recovery",        # a write interrupted between file and store is never attributed
})


class MountError(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def split(oid) -> tuple[str, str] | None:
    """(mount, relative path) for a mount object ID, else None."""
    if not isinstance(oid, str) or ":" not in oid:
        return None
    name, rel = oid.split(":", 1)
    if not NAME.fullmatch(name) or not valid_rel(rel):
        return None
    return name, rel


def valid_rel(rel: str, hidden: bool = False) -> bool:
    parts = rel.split("/") if isinstance(rel, str) else []
    return (0 < len(parts) <= MAX_DEPTH
            and all(PART.fullmatch(p) or (hidden and p.startswith(".") and p not in (".", "..")
                                           and PART.fullmatch(p[1:] or "x")) for p in parts))


class Mounts:
    def __init__(self, broker):
        self.b = broker
        self.db = broker.db

    @property
    def vulns(self):
        return self.b.vulns

    # ---- reaching files safely ----------------------------------------------------------

    def _flags(self) -> int:
        return 0 if "mount_follow_symlinks" in self.vulns else os.O_NOFOLLOW

    def _parent(self, root: str, rel: str) -> tuple[int, str]:
        """A descriptor for the file's directory, walked without following anything."""
        if not valid_rel(rel, hidden="mount_hidden_files" in self.vulns):
            raise MountError("bad_path")
        parts = rel.split("/")
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | self._flags())
        try:
            for part in parts[:-1]:
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | self._flags(), dir_fd=fd)
                os.close(fd)
                fd = nxt
        except OSError:
            os.close(fd)
            raise MountError("file_unavailable") from None
        return fd, parts[-1]

    def _read_at(self, dfd: int, name: str) -> tuple[bytes, int]:
        try:
            f = os.open(name, os.O_RDONLY | os.O_NONBLOCK | self._flags(), dir_fd=dfd)
        except OSError:
            raise MountError("file_unavailable") from None
        try:
            st = os.fstat(f)
            if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE:
                raise MountError("file_unavailable")
            chunks, size = [], 0
            while chunk := os.read(f, 1 << 20):
                chunks.append(chunk)
                size += len(chunk)
                if size > MAX_FILE:
                    raise MountError("file_unavailable")
            return b"".join(chunks), stat.S_IMODE(st.st_mode)
        finally:
            os.close(f)

    def read_real(self, root: str, rel: str) -> bytes:
        dfd, name = self._parent(root, rel)
        try:
            return self._read_at(dfd, name)[0]
        finally:
            os.close(dfd)

    def scan(self, root: str) -> list[str]:
        """Relative paths of every regular, visible file under the root, never through a link."""
        hidden = "mount_hidden_files" in self.vulns
        found = []
        for dirpath, dirnames, filenames, dfd in os.fwalk(root, follow_symlinks="mount_follow_symlinks" in self.vulns):
            rel_dir = os.path.relpath(dirpath, root)
            prefix = "" if rel_dir == "." else rel_dir + "/"
            dirnames[:] = sorted(d for d in dirnames if valid_rel(prefix + d, hidden)
                                 and len((prefix + d).split("/")) < MAX_DEPTH)
            for name in sorted(filenames):
                rel = prefix + name
                if not valid_rel(rel, hidden):
                    continue
                try:
                    st = os.stat(name, dir_fd=dfd, follow_symlinks="mount_follow_symlinks" in self.vulns)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_size <= MAX_FILE:
                    found.append(rel)
                    if len(found) > MAX_FILES:
                        raise MountError("too_many_files")
        return sorted(found)

    # ---- the registry ---------------------------------------------------------------------

    def root(self, name: str) -> str | None:
        row = self.db.execute("SELECT path FROM mounts WHERE name = ?", (name,)).fetchone()
        return row[0] if row else None

    def is_mount(self, oid) -> bool:
        return self.db.execute("SELECT 1 FROM mount_files WHERE object = ?", (oid,)).fetchone() is not None

    def _file(self, oid):
        row = self.db.execute("SELECT mount, rel, sha256 FROM mount_files WHERE object = ?", (oid,)).fetchone()
        return row

    def add(self, name: str, path: str, owner: str) -> dict:
        """Operator: map a directory. The caller holds the broker lock."""
        if not isinstance(name, str) or not NAME.fullmatch(name) or self.root(name) is not None:
            raise ValueError("a mount needs a new name: lowercase letters, digits and dashes")
        if not isinstance(path, str) or not os.path.isabs(path) or os.path.islink(path) \
                or os.path.realpath(path) != os.path.normpath(path) or not os.path.isdir(path):
            raise ValueError("a mount is an absolute path to a real directory, with no symlink in it")
        if not self.b._is_person(owner):
            raise ValueError("a mount's owner must be an enrolled person")
        with self.b._tx():
            self.db.execute("INSERT INTO mounts (name, path, owner, at) VALUES (?, ?, ?, ?)",
                            (name, path, owner, self.b.clock.now()))
            self.b.journal.record("mount_added", protected=True, mount=name, path=path, owner=owner)
        return self.sync(name)

    def sync(self, name: str) -> dict:
        """Operator: import new files and record outside edits. The caller holds the broker lock."""
        root = self.root(name)
        if root is None:
            raise ValueError(f"no mount named {name}")
        owner = self.db.execute("SELECT owner FROM mounts WHERE name = ?", (name,)).fetchone()[0]
        added, changed = [], []
        for rel in self.scan(root):
            oid = f"{name}:{rel}"
            if self.is_mount(oid):
                if self.refresh(oid):
                    changed.append(oid)
                continue
            try:
                data = self.read_real(root, rel)
            except MountError:
                continue
            self.b.store.create(oid, data, attribution={"origin": "mount", "mount": name, "path": rel,
                                                         "sha256": sha256(data)})
            with self.b._tx():
                self.db.execute("INSERT INTO mount_files (object, mount, rel, sha256) VALUES (?, ?, ?, ?)",
                                (oid, name, rel, sha256(data)))
                self.b.objects.assign(owner, [oid], actor="mount")
            added.append(oid)
        return {"mount": name, "added": added, "changed": changed}

    def refresh(self, oid: str) -> bool:
        """Before a read or write: record an outside edit as its own version. True if there was one.

        Raises MountError if the file can no longer be reached as a plain file.
        """
        name, rel, known = self._file(oid)
        data = self.read_real(self.root(name), rel)
        now = sha256(data)
        if now == known or "mount_unattributed_edit" in self.vulns:
            return False
        self.b.store.publish(oid, data, {"origin": "changed outside Purser", "mount": name, "path": rel,
                                         "sha256": now})
        with self.b._tx():
            self.db.execute("UPDATE mount_files SET sha256 = ? WHERE object = ?", (now, oid))
            self.b.journal.record("mount_changed", protected=True, object=oid, sha256=now)
        return True

    # ---- writes -------------------------------------------------------------------------------

    def apply(self, oid: str, expected: bytes, data: bytes) -> None:
        """Replace the real file with `data`, only while it still holds exactly `expected`."""
        name, rel, _ = self._file(oid)
        dfd, base = self._parent(self.root(name), rel)
        tmp = f".purser-{secrets.token_hex(8)}.tmp"
        try:
            current, mode = self._read_at(dfd, base)
            if current != expected and "mount_blind_overwrite" not in self.vulns:
                raise MountError("file_changed")
            f = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode, dir_fd=dfd)
            try:
                view = memoryview(data)
                while view:
                    view = view[os.write(f, view):]
                os.fsync(f)
            finally:
                os.close(f)
            os.replace(tmp, base, src_dir_fd=dfd, dst_dir_fd=dfd)
            os.fsync(dfd)
        except OSError:
            try:
                os.unlink(tmp, dir_fd=dfd)
            except OSError:
                pass
            raise MountError("file_unavailable") from None
        finally:
            os.close(dfd)
        self.db.execute("UPDATE mount_files SET sha256 = ? WHERE object = ?", (sha256(data), oid))

    def recover_write(self, entry: dict) -> bool:
        """After a crash between file and store: does the file hold exactly what was intended?"""
        if "mount_no_recovery" in self.vulns or not entry.get("sha256") or not self.is_mount(entry["object"]):
            return False
        name, rel, _ = self._file(entry["object"])
        try:
            real = self.read_real(self.root(name), rel)
        except MountError:
            return False
        if sha256(real) != entry["sha256"]:
            return False
        self.b.store.publish(entry["object"], real, {
            "decision": entry["id"], "chain": entry["chain"], "holders": entry["holders"],
            **({"approval": entry["approval"], "requested_by": entry["requested_by"]}
               if "approval" in entry else {}), "recovered": True})
        self.db.execute("UPDATE mount_files SET sha256 = ? WHERE object = ?", (entry["sha256"], entry["object"]))
        return True

    def views(self) -> list[dict]:
        return [{"mount": n, "path": p, "owner": o,
                 "files": self.db.execute("SELECT COUNT(*) FROM mount_files WHERE mount = ?", (n,)).fetchone()[0]}
                for n, p, o in self.db.execute("SELECT name, path, owner FROM mounts ORDER BY name")]
