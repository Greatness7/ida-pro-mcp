"""Tests for idalib_server integration helpers."""

import os
import sys

from ..framework import test

try:
    from ida_pro_mcp import idalib_server
except ImportError:
    _parent = os.path.join(os.path.dirname(__file__), "..", "..")
    sys.path.insert(0, _parent)
    try:
        import idalib_server  # type: ignore
    finally:
        sys.path.remove(_parent)


@test()
def test_idalib_health_treats_successful_server_health_as_ready():
    """idalib_health should report ready when server_health returns a healthy payload."""
    original_with_database_lock = idalib_server._with_database_lock
    original_server_health = idalib_server.server_health

    class _FakeSession:
        def to_dict(self):
            return {
                "idb": "dummy.i64",
                "idb_path": "C:/ida/dummy.i64",
                "session_id": "sess-1",
                "input_path": "dummy.bin",
                "filename": "dummy.bin",
                "created_at": "now",
                "last_accessed": "now",
                "is_analyzing": False,
                "metadata": {},
                "is_active": True,
            }

    def fake_with_database_lock(idb, callback):
        session = _FakeSession()
        return session, callback(session)

    idalib_server._with_database_lock = fake_with_database_lock
    idalib_server.server_health = lambda: {
        "uptime_sec": 1.0,
        "module": "dummy.bin",
        "imagebase": "0x0",
        "strings_cache_ready": True,
        "hexrays_ready": False,
    }
    try:
        result = idalib_server.idalib_health("dummy.i64")
        assert result["error"] is None
        assert result["health"]["module"] == "dummy.bin"
        assert result["ready"] is True
    finally:
        idalib_server._with_database_lock = original_with_database_lock
        idalib_server.server_health = original_server_health


@test()
def test_idalib_tools_call_wrapper_requires_idb_for_database_bound_tools():
    """The idalib tools/call wrapper should reject DB-bound calls without idb."""
    result = idalib_server.MCP_SERVER.registry.methods["tools/call"](
        "decompile",
        {"addr": "0x1000"},
    )
    assert result.get("isError") is True
    assert "missing_idb" in result["content"][0]["text"]
