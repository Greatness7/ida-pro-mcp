"""Tests for the shared IDB registry."""

from ...database_registry import DatabaseRegistry, DuplicateIdbError, UnknownIdbError
from ..framework import test


@test()
def test_database_registry_registers_resolves_and_invalidates():
    """Proxy and idalib targets should round-trip through the registry."""
    registry = DatabaseRegistry()
    proxy_idb = registry.register_proxy(
        "127.0.0.1",
        13337,
        metadata={"binary": "a.bin", "idb_path": "C:/ida/a.i64"},
    )
    idalib_idb = registry.register_idalib(
        "sess-1",
        metadata={"binary": "b.bin", "idb_path": "C:/ida/b.i64"},
    )

    proxy_entry = registry.resolve(proxy_idb)
    idalib_entry = registry.resolve(idalib_idb)

    assert proxy_entry.idb == "a.i64"
    assert proxy_entry.idb_path.endswith("a.i64")
    assert proxy_entry.kind == "proxy"
    assert proxy_entry.target == ("127.0.0.1", 13337)
    assert idalib_entry.idb == "b.i64"
    assert idalib_entry.kind == "idalib"
    assert idalib_entry.target == "sess-1"

    assert registry.invalidate(proxy_idb) is True
    try:
        registry.resolve(proxy_idb)
        assert False, "resolve should fail after invalidation"
    except UnknownIdbError:
        pass


@test()
def test_database_registry_registration_is_idempotent_per_target():
    """Re-registering the same target should keep the same idb selector."""
    registry = DatabaseRegistry()
    first = registry.register_proxy(
        "127.0.0.1",
        14444,
        metadata={"binary": "a.bin", "idb_path": "C:/ida/a.i64"},
    )
    second = registry.register_proxy(
        "127.0.0.1",
        14444,
        metadata={"reachable": True, "idb_path": "C:/ida/a.i64"},
    )
    assert first == second
    entry = registry.resolve(first)
    assert entry.metadata["binary"] == "a.bin"
    assert entry.metadata["reachable"] is True


@test()
def test_database_registry_rejects_duplicate_active_idb_selectors():
    """Two active targets cannot share the same idb basename."""
    registry = DatabaseRegistry()
    registry.register_proxy(
        "127.0.0.1",
        14444,
        metadata={"idb_path": "C:/ida/shared.i64"},
    )
    try:
        registry.register_idalib(
            "sess-2",
            metadata={"idb_path": "D:/other/shared.i64"},
        )
        assert False, "duplicate idb selectors should fail"
    except DuplicateIdbError:
        pass
