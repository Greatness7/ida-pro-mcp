"""Tests for the discovery API module (api_discovery.py)."""

import importlib
import os
import sys
import tempfile

from .. import api_discovery
from ..framework import test


class _SavedState:
    def __enter__(self):
        self._local_host = api_discovery._LOCAL_HOST
        self._local_port = api_discovery._LOCAL_PORT
        self._local_idb = api_discovery._LOCAL_IDB
        self._proxied = api_discovery.is_request_proxied()
        return self

    def __exit__(self, *exc):
        api_discovery._LOCAL_HOST = self._local_host
        api_discovery._LOCAL_PORT = self._local_port
        api_discovery._LOCAL_IDB = self._local_idb
        api_discovery.set_request_proxied(self._proxied)


@test()
def test_find_existing_idb_prefers_i64_over_idb():
    """_find_existing_idb prefers .i64 over .idb when both exist."""
    with tempfile.TemporaryDirectory() as tmp:
        base = os.path.join(tmp, "sample")
        binary = base + ".exe"
        i64 = base + ".i64"
        idb = base + ".idb"
        for path in (binary, i64, idb):
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("")
        assert api_discovery._find_existing_idb(binary) == i64


@test()
def test_find_existing_idb_returns_none_when_missing():
    """_find_existing_idb returns None when no IDB exists."""
    with tempfile.TemporaryDirectory() as tmp:
        binary = os.path.join(tmp, "sample.exe")
        with open(binary, "w", encoding="utf-8") as handle:
            handle.write("")
        assert api_discovery._find_existing_idb(binary) is None


@test()
def test_list_instances_includes_idb_and_marks_local_active():
    """list_instances should expose IDB selectors and mark the local database active."""
    with _SavedState():
        original_discover = api_discovery.discover_instances
        original_probe = api_discovery.probe_instance
        api_discovery.set_local_instance("127.0.0.1", 13337)
        api_discovery.discover_instances = lambda: [
            {
                "host": "127.0.0.1",
                "port": 13337,
                "pid": 1,
                "binary": "local.bin",
                "idb_path": "local.i64",
                "started_at": "now",
            },
            {
                "host": "127.0.0.1",
                "port": 14444,
                "pid": 2,
                "binary": "other.bin",
                "idb_path": "other.i64",
                "started_at": "now",
            },
        ]
        api_discovery.probe_instance = lambda host, port: True
        try:
            result = api_discovery.list_instances()
            assert len(result) == 2
            assert {item["idb"] for item in result} == {"local.i64", "other.i64"}
            local = next(item for item in result if item["port"] == 13337)
            remote = next(item for item in result if item["port"] == 14444)
            assert local["active"] is True
            assert remote["active"] is False
        finally:
            api_discovery.discover_instances = original_discover
            api_discovery.probe_instance = original_probe


@test()
def test_direct_plugin_call_requires_idb_for_database_bound_tools():
    """Direct plugin tool calls should reject missing idb on DB-bound tools."""
    result = api_discovery.MCP_SERVER.registry.methods["tools/call"](
        "decompile",
        {"addr": "0x1000"},
    )
    assert result.get("isError") is True
    assert "missing_idb" in result["content"][0]["text"]


@test()
def test_plugin_call_rejects_wrong_idb():
    """Plugin calls should reject an idb that does not match the local database."""
    with _SavedState():
        api_discovery._LOCAL_IDB = "local.i64"
        result = api_discovery.MCP_SERVER.registry.methods["tools/call"](
            "decompile",
            {"idb": "other.i64"},
        )
        assert result.get("isError") is True
        assert "unknown_idb" in result["content"][0]["text"]


@test()
def test_plugin_resource_read_rejects_wrong_idb():
    """Plugin resource reads should reject an idb that does not match the local database."""
    with _SavedState():
        api_discovery._LOCAL_IDB = "local.i64"
        result = api_discovery.MCP_SERVER.registry.methods["resources/read"](
            "ida://other.i64/idb/metadata"
        )
        assert result.get("isError") is True
        assert "unknown_idb" in result["contents"][0]["text"]


@test()
def test_api_discovery_imports_when_ida_mcp_is_top_level_package():
    """api_discovery should import cleanly from IDA's flat plugin layout."""
    plugin_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    saved_modules = {
        name: module
        for name, module in sys.modules.items()
        if name == "database_registry"
        or name == "resource_uri"
        or name == "ida_mcp"
        or name.startswith("ida_mcp.")
    }

    for name in list(saved_modules):
        sys.modules.pop(name, None)

    sys.path.insert(0, plugin_root)
    try:
        imported = importlib.import_module("ida_mcp.api_discovery")
        assert imported.normalize_idb.__name__ == "normalize_idb"
    finally:
        sys.path.remove(plugin_root)
        for name in list(sys.modules):
            if (
                name == "database_registry"
                or name == "resource_uri"
                or name == "ida_mcp"
                or name.startswith("ida_mcp.")
            ):
                sys.modules.pop(name, None)
        sys.modules.update(saved_modules)


@test()
def test_api_resources_imports_when_ida_mcp_is_top_level_package():
    """api_resources should import cleanly from IDA's flat plugin layout."""
    plugin_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    saved_modules = {
        name: module
        for name, module in sys.modules.items()
        if name == "database_registry"
        or name == "resource_uri"
        or name == "ida_mcp"
        or name.startswith("ida_mcp.")
    }

    for name in list(saved_modules):
        sys.modules.pop(name, None)

    sys.path.insert(0, plugin_root)
    try:
        imported = importlib.import_module("ida_mcp.api_resources")
        assert (
            imported.extract_idb_from_resource_uri.__name__
            == "extract_idb_from_resource_uri"
        )
        assert imported.idb_resource_uri("idb/metadata") == "ida://{idb}/idb/metadata"
    finally:
        sys.path.remove(plugin_root)
        for name in list(sys.modules):
            if (
                name == "database_registry"
                or name == "resource_uri"
                or name == "ida_mcp"
                or name.startswith("ida_mcp.")
            ):
                sys.modules.pop(name, None)
        sys.modules.update(saved_modules)
