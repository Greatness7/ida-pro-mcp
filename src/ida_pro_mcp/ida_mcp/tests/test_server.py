"""Tests for the top-level stdio proxy server (server.py) and unsafe tool gating."""

import argparse
import contextlib
import importlib
import os
import sys

from ..framework import test
from ..rpc import MCP_SERVER, MCP_UNSAFE
from ...database_registry import DatabaseRegistry

try:
    from ida_pro_mcp import server
except ImportError:
    _parent = os.path.join(os.path.dirname(__file__), "..", "..")
    sys.path.insert(0, _parent)
    try:
        import server  # type: ignore
    finally:
        sys.path.remove(_parent)


@test()
def test_resource_uri_imports_when_package_dir_is_on_sys_path():
    """resource_uri should import cleanly when server.py runs as a flat module."""
    package_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    saved_modules = {
        name: module
        for name, module in sys.modules.items()
        if name == "database_registry" or name == "resource_uri"
    }

    for name in list(saved_modules):
        sys.modules.pop(name, None)

    sys.path.insert(0, package_root)
    try:
        imported = importlib.import_module("resource_uri")
        assert (
            imported.extract_idb_from_resource_uri("ida://sample.i64/idb/metadata")
            == "sample.i64"
        )
    finally:
        sys.path.remove(package_root)
        for name in list(sys.modules):
            if name == "database_registry" or name == "resource_uri":
                sys.modules.pop(name, None)
        sys.modules.update(saved_modules)


class _FakeHttpResponse:
    status = 200
    reason = "OK"

    def __init__(self, body=b'{"jsonrpc":"2.0","result":{}}'):
        self._body = body

    def read(self):
        return self._body


class _RecordingConnection:
    calls = []

    def __init__(self, host, port, timeout=None):
        self.host = host
        self.port = port
        self.timeout = timeout

    def request(self, method, path, body=None, headers=None):
        self.__class__.calls.append(
            {
                "host": self.host,
                "port": self.port,
                "timeout": self.timeout,
                "method": method,
                "path": path,
                "body": body,
                "headers": headers or {},
            }
        )

    def getresponse(self):
        return _FakeHttpResponse()

    def close(self):
        pass


@contextlib.contextmanager
def _saved_target():
    """Preserve proxy routing state across assertions."""
    old_registry = server._proxy_registry
    old_default_proxy_target = server._default_proxy_target
    old_session = getattr(server.mcp._transport_session_id, "data", None)
    old_exts = getattr(server.mcp._enabled_extensions, "data", set())
    try:
        server._proxy_registry = DatabaseRegistry()
        server._default_proxy_target = None
        yield
    finally:
        server._proxy_registry = old_registry
        server._default_proxy_target = old_default_proxy_target
        server.mcp._transport_session_id.data = old_session
        server.mcp._enabled_extensions.data = old_exts


@test()
def test_tools_list_keeps_discovery_and_launch_tools_when_ida_unreachable():
    """tools/list should still expose local discovery/recovery tools when IDA is down."""
    with _saved_target():
        server._set_default_proxy_target("127.0.0.1", 1)
        req = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
        result = server.dispatch_proxy(req)
        assert "result" in result, (
            f"Expected successful tools/list response, got: {result}"
        )
        tool_names = {tool["name"] for tool in result["result"].get("tools", [])}
        assert "list_instances" in tool_names
        assert "open_file" in tool_names


@test()
def test_server_proxy_to_instance_forwards_session_and_extensions():
    """Top-level proxy requests should preserve MCP session and enabled extensions."""
    with _saved_target():
        original_conn = server.http.client.HTTPConnection
        _RecordingConnection.calls = []
        server.http.client.HTTPConnection = _RecordingConnection
        server.mcp._transport_session_id.data = "http:session-456"
        server.mcp._enabled_extensions.data = {"dbg"}
        try:
            server._proxy_to_instance("127.0.0.1", 13337, b"{}")
            assert len(_RecordingConnection.calls) == 1
            call = _RecordingConnection.calls[0]
            assert call["path"] == "/mcp?ext=dbg"
            assert call["headers"].get("X-MCP-Proxied") == "1"
            assert call["headers"].get("Mcp-Session-Id") == "session-456"
        finally:
            server.http.client.HTTPConnection = original_conn


@test()
def test_resolve_ida_rpc_preserves_ext_query_param():
    """--ida-rpc http://host:port/mcp?ext=dbg should seed enabled extensions."""
    with _saved_target():
        args = argparse.Namespace(ida_rpc="http://10.0.0.1:9999/mcp?ext=dbg")
        server._resolve_ida_rpc(args)
        assert server._get_default_proxy_target() == ("10.0.0.1", 9999)
        exts = getattr(server.mcp._enabled_extensions, "data", set())
        assert "dbg" in exts, f"Expected 'dbg' in enabled extensions, got: {exts}"


@test()
def test_resolve_ida_rpc_preserves_multiple_ext_query_params():
    """--ida-rpc with ext=dbg,extra should seed both extensions."""
    with _saved_target():
        args = argparse.Namespace(ida_rpc="http://10.0.0.1:9999/mcp?ext=dbg,extra")
        server._resolve_ida_rpc(args)
        exts = getattr(server.mcp._enabled_extensions, "data", set())
        assert "dbg" in exts, f"Expected 'dbg' in extensions, got: {exts}"
        assert "extra" in exts, f"Expected 'extra' in extensions, got: {exts}"


@test()
def test_resolve_ida_rpc_no_ext_leaves_extensions_empty():
    """--ida-rpc without ext param should not add spurious extensions."""
    with _saved_target():
        server.mcp._enabled_extensions.data = set()
        args = argparse.Namespace(ida_rpc="http://10.0.0.1:9999")
        server._resolve_ida_rpc(args)
        exts = getattr(server.mcp._enabled_extensions, "data", set())
        assert len(exts) == 0, f"Expected no extensions, got: {exts}"


@test()
def test_dispatch_proxy_requires_idb_for_database_bound_tools():
    """Proxy-routed database-bound tools should reject missing idb."""
    with _saved_target():
        req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "decompile", "arguments": {"addr": "0x1000"}},
        }
        result = server.dispatch_proxy(req)
        assert result["error"]["message"] == "missing_idb"


@test()
def test_dispatch_proxy_routes_by_idb():
    """Proxy dispatch should resolve host and port strictly from idb."""
    with _saved_target():
        idb = server._register_proxy_target(
            "127.0.0.1",
            15555,
            {"binary": "a.bin", "idb_path": "C:/ida/a.i64"},
        )
        original_proxy = server._proxy_to_instance
        calls = []

        def fake_proxy(host, port, payload):
            calls.append((host, port, payload))
            return {"jsonrpc": "2.0", "result": {}}

        server._proxy_to_instance = fake_proxy
        try:
            req = {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "decompile",
                    "arguments": {"idb": idb, "addr": "0x1000"},
                },
            }
            result = server.dispatch_proxy(req)
            assert result["result"] == {}
            assert calls and calls[0][0:2] == ("127.0.0.1", 15555)
            forwarded_request = calls[0][2]
            assert forwarded_request["params"]["arguments"]["idb"] == idb
        finally:
            server._proxy_to_instance = original_proxy


@test()
def test_resource_read_routes_by_idb():
    """Proxy resource reads should route strictly by the idb encoded in the URI."""
    with _saved_target():
        server._register_proxy_target(
            "127.0.0.1",
            15556,
            {"binary": "a.bin", "idb_path": "C:/ida/a.i64"},
        )
        original_proxy = server._proxy_to_instance
        calls = []

        def fake_proxy(host, port, payload):
            calls.append((host, port, payload))
            return {"jsonrpc": "2.0", "result": {"contents": []}}

        server._proxy_to_instance = fake_proxy
        try:
            req = {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "resources/read",
                "params": {"uri": "ida://a.i64/idb/metadata"},
            }
            result = server.dispatch_proxy(req)
            assert result["result"] == {"contents": []}
            assert calls and calls[0][0:2] == ("127.0.0.1", 15556)
        finally:
            server._proxy_to_instance = original_proxy


@test()
def test_ida_rpc_ext_flows_through_to_proxy_path():
    """Extensions from --ida-rpc should appear in proxied request path."""
    with _saved_target():
        original_conn = server.http.client.HTTPConnection
        _RecordingConnection.calls = []
        server.http.client.HTTPConnection = _RecordingConnection
        try:
            args = argparse.Namespace(ida_rpc="http://10.0.0.1:9999/mcp?ext=dbg")
            server._resolve_ida_rpc(args)
            server._proxy_to_instance("10.0.0.1", 9999, b"{}")
            assert len(_RecordingConnection.calls) == 1
            assert _RecordingConnection.calls[0]["path"] == "/mcp?ext=dbg"
        finally:
            server.http.client.HTTPConnection = original_conn


# ---------------------------------------------------------------------------
# Unsafe tool gating (idalib registry-removal approach, mirrors idalib_server)
# ---------------------------------------------------------------------------


@contextlib.contextmanager
def _saved_tools():
    """Save and restore the tools registry so removal tests are non-destructive."""
    original = MCP_SERVER.tools.methods.copy()
    try:
        yield
    finally:
        MCP_SERVER.tools.methods = original


@test()
def test_unsafe_tools_registered():
    """@unsafe decorator should populate MCP_UNSAFE with known tool names."""
    assert len(MCP_UNSAFE) > 0, "MCP_UNSAFE is empty — no tools marked @unsafe"
    assert "py_eval" in MCP_UNSAFE, "py_eval should be marked @unsafe"
    assert "py_exec_file" in MCP_UNSAFE, "py_exec_file should be marked @unsafe"


@test()
def test_unsafe_tools_present_by_default():
    """Unsafe tools should be in the registry by default (plugin behavior)."""
    tool_names = set(MCP_SERVER.tools.methods)
    for name in ("py_eval", "py_exec_file"):
        assert name in tool_names, f"{name} should be present by default"


@test()
def test_unsafe_tools_hidden_after_removal():
    """tools/list should exclude tools removed from the registry (idalib --unsafe behavior)."""
    with _saved_tools():
        for name in MCP_UNSAFE:
            MCP_SERVER.tools.methods.pop(name, None)
        result = MCP_SERVER._mcp_tools_list()
        tool_names = {t["name"] for t in result.get("tools", [])}
        leaked = MCP_UNSAFE & tool_names
        assert not leaked, f"Removed unsafe tools still listed: {leaked}"


@test()
def test_unsafe_tool_call_rejected_after_removal():
    """tools/call for a removed tool should return an error."""
    with _saved_tools():
        for name in MCP_UNSAFE:
            MCP_SERVER.tools.methods.pop(name, None)
        result = MCP_SERVER._mcp_tools_call("py_eval", {"code": "pass"})
        assert result.get("isError"), f"Expected error for removed tool, got: {result}"


@test()
def test_safe_tools_unaffected_by_unsafe_removal():
    """Non-unsafe tools should remain callable after unsafe removal."""
    with _saved_tools():
        for name in MCP_UNSAFE:
            MCP_SERVER.tools.methods.pop(name, None)
        assert "decompile" not in MCP_UNSAFE, "decompile should not be unsafe"
        assert "decompile" in MCP_SERVER.tools.methods, (
            "decompile should survive removal"
        )
