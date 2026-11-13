"""Versioned object store.

Objects are addressed by stable IDs. Names are a lookup convenience that
can be rebound, which is how tests replace "the file at this path" after
it was picked (note 46). In phase 1 the store is in memory; the observer
reads it directly rather than asking the broker.
"""

from __future__ import annotations

from dataclasses import dataclass, field

NAME_PREFIX = "name:"


class UnknownObject(KeyError):
    pass


@dataclass(frozen=True)
class Version:
    number: int
    data: bytes
    attribution: dict = field(default_factory=dict)


class VersionedStore:
    def __init__(self) -> None:
        self._objects: dict[str, list[Version]] = {}
        self._names: dict[str, str] = {}

    def create(self, object_id: str, data: bytes, name: str | None = None, attribution: dict | None = None) -> None:
        if object_id in self._objects:
            raise ValueError(f"object {object_id} exists")
        self._objects[object_id] = [Version(1, data, attribution or {"origin": "fixture"})]
        if name is not None:
            self._names[name] = object_id

    def bind_name(self, name: str, object_id: str) -> None:
        if object_id not in self._objects:
            raise UnknownObject(object_id)
        self._names[name] = object_id

    def resolve(self, ref: str) -> str:
        """Turn an object reference ("obj-id" or "name:...") into an object ID."""
        if ref.startswith(NAME_PREFIX):
            try:
                return self._names[ref[len(NAME_PREFIX):]]
            except KeyError:
                raise UnknownObject(ref) from None
        if ref not in self._objects:
            raise UnknownObject(ref)
        return ref

    def ids(self) -> list[str]:
        return sorted(self._objects)

    def latest(self, object_id: str) -> Version:
        return self._objects[object_id][-1]

    def get(self, object_id: str, number: int) -> Version:
        versions = self._objects[object_id]
        if not 1 <= number <= len(versions):
            raise UnknownObject(f"{object_id}@{number}")
        return versions[number - 1]

    def history(self, object_id: str) -> list[Version]:
        return list(self._objects[object_id])

    def publish(self, object_id: str, data: bytes, attribution: dict) -> Version:
        versions = self._objects[object_id]
        version = Version(len(versions) + 1, data, attribution)
        versions.append(version)
        return version

    def cleanup_partial(self) -> None:
        """Nothing is ever half-written in memory."""
