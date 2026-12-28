"""File-backed versioned store with the same interface as VersionedStore.

The on-disk layout is part of the protocol (protocol.md, "Observer
interface"), so an independent observer can read it without this code:

    <root>/names.json                  {"name": "object-id", ...}
    <root>/objects/<oid>/<n>.data      bytes of version n (n starts at 1)
    <root>/objects/<oid>/<n>.json      attribution for version n

A version is published by writing both files under temporary names and
renaming the .data file last, so a reader never sees a half-written one.

It is also durable before `publish` returns, so the journal never records
a version that a power cut could take back: each file's contents are
synced before it is renamed, and the directory after, so the renames
themselves survive.
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path

from .store import NAME_PREFIX, UnknownObject, Version


def _write_synced(path: Path, data: bytes) -> None:
    with open(path, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def _sync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


ENCODED = "m~"  # directory names of mapped files' objects, whose IDs hold "/"


def _decode(name: str) -> str:
    if name.startswith(ENCODED):
        return base64.urlsafe_b64decode(name[len(ENCODED):].encode()).decode()
    return name


class FileStore:
    def __init__(self, root: Path, durable: bool = True) -> None:
        self.root = Path(root)
        self.durable = durable  # off only for the `no_fsync` control
        (self.root / "objects").mkdir(parents=True, exist_ok=True)
        if not (self.root / "names.json").exists():
            self._write_names({})

    def _write(self, path: Path, data: bytes) -> None:
        if self.durable:
            _write_synced(path, data)
        else:
            path.write_bytes(data)

    def _synced(self, directory: Path) -> None:
        if self.durable:
            _sync_dir(directory)

    # -- layout helpers --

    def _dir(self, object_id: str) -> Path:
        if not isinstance(object_id, str) or not object_id or object_id.startswith(".") \
                or object_id.startswith(ENCODED):
            raise UnknownObject(object_id)
        if "/" in object_id:  # a mapped file's path (step 45): one directory, its name encoded
            if ":" not in object_id.split("/", 1)[0]:  # only a mapped file's ID holds "/"
                raise UnknownObject(object_id)
            return self.root / "objects" / (ENCODED + base64.urlsafe_b64encode(object_id.encode()).decode())
        return self.root / "objects" / object_id

    def _names(self) -> dict[str, str]:
        return json.loads((self.root / "names.json").read_text())

    def _write_names(self, names: dict[str, str]) -> None:
        tmp = self.root / "names.json.tmp"
        self._write(tmp, json.dumps(names, sort_keys=True).encode())
        os.replace(tmp, self.root / "names.json")
        self._synced(self.root)

    def _count(self, object_id: str) -> int:
        d = self._dir(object_id)
        if not d.is_dir():
            raise UnknownObject(object_id)
        return sum(1 for p in d.iterdir() if p.suffix == ".data")

    def _write_version(self, object_id: str, number: int, data: bytes, attribution: dict) -> Version:
        d = self._dir(object_id)
        meta_tmp, data_tmp = d / f".{number}.json.tmp", d / f".{number}.data.tmp"
        self._write(meta_tmp, json.dumps(attribution, sort_keys=True).encode())
        self._write(data_tmp, data)
        os.replace(meta_tmp, d / f"{number}.json")
        os.replace(data_tmp, d / f"{number}.data")
        self._synced(d)
        return Version(number, data, attribution)

    # -- VersionedStore interface --

    def create(self, object_id: str, data: bytes, name: str | None = None, attribution: dict | None = None) -> None:
        d = self._dir(object_id)
        if d.exists() and any(d.glob("*.data")):
            raise ValueError(f"object {object_id} exists")
        d.mkdir(exist_ok=True)  # a crash may have left it empty: nothing was published there
        self._synced(d.parent)
        self._write_version(object_id, 1, data, attribution or {"origin": "fixture"})
        if name is not None:
            self.bind_name(name, object_id)

    def bind_name(self, name: str, object_id: str) -> None:
        self._count(object_id)  # must exist
        names = self._names()
        names[name] = object_id
        self._write_names(names)

    def resolve(self, ref: str) -> str:
        if ref.startswith(NAME_PREFIX):
            try:
                return self._names()[ref[len(NAME_PREFIX):]]
            except KeyError:
                raise UnknownObject(ref) from None
        self._count(ref)
        return ref

    def ids(self) -> list[str]:
        return sorted(_decode(p.name) for p in (self.root / "objects").iterdir()
                      if p.is_dir() and not p.name.startswith(".") and any(p.glob("*.data")))

    def get(self, object_id: str, number: int) -> Version:
        if not 1 <= number <= self._count(object_id):
            raise UnknownObject(f"{object_id}@{number}")
        d = self._dir(object_id)
        return Version(number, (d / f"{number}.data").read_bytes(),
                       json.loads((d / f"{number}.json").read_text()))

    def latest(self, object_id: str) -> Version:
        return self.get(object_id, self._count(object_id))

    def history(self, object_id: str) -> list[Version]:
        return [self.get(object_id, n) for n in range(1, self._count(object_id) + 1)]

    def publish(self, object_id: str, data: bytes, attribution: dict) -> Version:
        return self._write_version(object_id, self._count(object_id) + 1, data, attribution)

    def cleanup_partial(self) -> None:
        """Remove temporary files left by a crash mid-publish. They were never visible."""
        for tmp in (self.root / "objects").glob("*/.*.tmp"):
            tmp.unlink()
