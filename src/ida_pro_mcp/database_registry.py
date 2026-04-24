from __future__ import annotations

import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal


def normalize_idb(value: str | Path) -> str:
    idb = Path(str(value)).name.strip()
    if not idb:
        raise ValueError("idb selector cannot be empty")
    return idb


def canonicalize_idb_path(value: str | Path) -> str:
    return str(Path(value).expanduser().resolve(strict=False))


def _idb_key(value: str | Path) -> str:
    return normalize_idb(value).casefold()


@dataclass(frozen=True)
class RegistryEntry:
    idb: str
    idb_path: str
    kind: Literal["proxy", "idalib"]
    target: Any
    metadata: dict[str, Any] = field(default_factory=dict)


class UnknownIdbError(RuntimeError):
    def __init__(self, idb: str):
        normalized = normalize_idb(idb)
        super().__init__(f"Unknown idb: {normalized}")
        self.idb = normalized

    def to_error_payload(self) -> dict[str, str]:
        return {
            "error": "unknown_idb",
            "idb": self.idb,
            "hint": "call list_instances or idalib_list to discover current IDBs",
        }


class DuplicateIdbError(RuntimeError):
    def __init__(self, idb: str):
        normalized = normalize_idb(idb)
        super().__init__(f"Duplicate active idb selector: {normalized}")
        self.idb = normalized


class DatabaseRegistry:
    def __init__(self):
        self._entries: dict[str, RegistryEntry] = {}
        self._targets: dict[tuple[str, Any], str] = {}
        self._lock = threading.Lock()

    def register_proxy(
        self, host: str, port: int, *, metadata: dict[str, Any] | None = None
    ) -> str:
        return self._register(
            kind="proxy",
            target=(host, port),
            metadata=metadata or {},
        )

    def register_idalib(
        self, session_id: str, *, metadata: dict[str, Any] | None = None
    ) -> str:
        return self._register(
            kind="idalib",
            target=session_id,
            metadata=metadata or {},
        )

    def _register(
        self, *, kind: Literal["proxy", "idalib"], target: Any, metadata: dict[str, Any]
    ) -> str:
        idb, idb_path = self._extract_idb_details(metadata)
        idb_key = _idb_key(idb)
        key = (kind, target)
        with self._lock:
            existing_key = self._targets.get(key)
            existing_entry = self._entries.get(existing_key) if existing_key else None
            conflicting = self._entries.get(idb_key)
            if (
                conflicting is not None
                and (conflicting.kind, conflicting.target) != key
            ):
                raise DuplicateIdbError(idb)

            merged_metadata = dict(existing_entry.metadata) if existing_entry else {}
            merged_metadata.update(metadata)
            merged_metadata["idb"] = idb
            merged_metadata["idb_path"] = idb_path

            if existing_entry is not None and existing_key != idb_key:
                self._entries.pop(existing_key, None)

            self._entries[idb_key] = RegistryEntry(
                idb=idb,
                idb_path=idb_path,
                kind=kind,
                target=target,
                metadata=merged_metadata,
            )
            self._targets[key] = idb_key
            return idb

    def resolve(self, idb: str) -> RegistryEntry:
        with self._lock:
            entry = self._entries.get(_idb_key(idb))
            if entry is None:
                raise UnknownIdbError(idb)
            return entry

    def list(self) -> list[RegistryEntry]:
        with self._lock:
            return list(self._entries.values())

    def invalidate(self, idb: str) -> bool:
        with self._lock:
            entry = self._entries.pop(_idb_key(idb), None)
            if entry is None:
                return False
            self._targets.pop((entry.kind, entry.target), None)
            return True

    @staticmethod
    def _extract_idb_details(metadata: dict[str, Any]) -> tuple[str, str]:
        raw_idb = metadata.get("idb") or metadata.get("idb_path")
        if raw_idb is None:
            raise ValueError("metadata must include idb or idb_path")

        idb = normalize_idb(str(raw_idb))
        raw_idb_path = metadata.get("idb_path") or idb
        idb_path = canonicalize_idb_path(str(raw_idb_path))
        return idb, idb_path
