import argparse
import http.client
import json
import os
import sys
import traceback
from typing import Annotated, Any, TYPE_CHECKING, TypedDict
from urllib.parse import parse_qs, urlparse

if TYPE_CHECKING:
    from ida_pro_mcp.ida_mcp.zeromcp import McpServer
    from ida_pro_mcp.ida_mcp.zeromcp.jsonrpc import JsonRpcRequest, JsonRpcResponse
else:
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "ida_mcp"))
    from zeromcp import McpServer
    from zeromcp.jsonrpc import JsonRpcRequest, JsonRpcResponse

    sys.path.pop(0)

try:
    from .installer import (
        list_available_clients,
        print_mcp_config,
        run_install_command,
        set_ida_rpc,
    )
except ImportError:
    from installer import (
        list_available_clients,
        print_mcp_config,
        run_install_command,
        set_ida_rpc,
    )

try:
    from .ida_mcp.discovery import discover_instances, probe_instance
except ImportError:
    try:
        from ida_mcp.discovery import discover_instances, probe_instance
    except ImportError:
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), "ida_mcp"))
        from discovery import discover_instances, probe_instance

        sys.path.pop(0)

# Keep resource-URI parsing in an import-safe top-level module. Importing
# ida_pro_mcp.ida_mcp.* here would pull in IDA-only modules and break CLI paths
# like --uninstall on machines that are not running inside IDA.
try:
    from .resource_uri import extract_idb_from_resource_uri
except ImportError:
    from resource_uri import extract_idb_from_resource_uri

try:
    from .database_registry import DatabaseRegistry, UnknownIdbError
except ImportError:
    from database_registry import DatabaseRegistry, UnknownIdbError


class ProxyInstanceInfo(TypedDict, total=False):
    idb: str
    host: str
    port: int
    pid: int
    binary: str
    idb_path: str
    started_at: str
    reachable: bool
    active: bool


class ProxyOpenFileResult(TypedDict, total=False):
    success: bool
    idb: str
    idb_path: str
    host: str
    port: int
    binary: str
    pid: int
    switched: bool
    message: str
    error: str
    result: Any


DEFAULT_IDA_HOST = "127.0.0.1"
DEFAULT_IDA_PORT = 13337

_proxy_registry = DatabaseRegistry()
_default_proxy_target: tuple[str, int] | None = None

mcp = McpServer("ida-pro-mcp")
dispatch_original = mcp.registry.dispatch

LOCAL_TOOLS = {"list_instances", "open_file"}


def _get_proxy_request_path() -> str:
    """Build the proxied MCP path, preserving enabled extensions."""
    enabled = sorted(getattr(mcp._enabled_extensions, "data", set()))
    if enabled:
        return f"/mcp?ext={','.join(enabled)}"
    return "/mcp"


def _get_proxy_request_headers() -> dict[str, str]:
    """Build proxy request headers, preserving HTTP MCP session identity."""
    headers = {"Content-Type": "application/json", "X-MCP-Proxied": "1"}
    transport_session_id = mcp.get_current_transport_session_id()
    if transport_session_id and transport_session_id.startswith("http:"):
        session_id = transport_session_id.split(":", 1)[1]
        if session_id and session_id != "anonymous":
            headers["Mcp-Session-Id"] = session_id
    return headers


def _proxy_to_instance(host: str, port: int, payload: bytes | str | dict) -> dict:
    """Send a JSON-RPC request to a specific IDA instance and return the response."""
    if isinstance(payload, dict):
        payload = json.dumps(payload)
    elif isinstance(payload, str):
        payload = payload.encode("utf-8")

    conn = http.client.HTTPConnection(host, port, timeout=30)
    try:
        conn.request(
            "POST",
            _get_proxy_request_path(),
            payload,
            _get_proxy_request_headers(),
        )
        response = conn.getresponse()
        raw_data = response.read().decode()
        if response.status >= 400:
            raise RuntimeError(f"HTTP {response.status} {response.reason}: {raw_data}")
        return json.loads(raw_data)
    finally:
        conn.close()


def _proxy_to_ida(payload: bytes | str | dict) -> dict:
    """Send a JSON-RPC request to the active IDA instance and return the response."""
    target = _get_default_proxy_target()
    if target is None:
        raise RuntimeError("No default IDA target is registered")
    host, port = target
    return _proxy_to_instance(host, port, payload)


def _call_ida_tool(host: str, port: int, name: str, arguments: dict[str, Any]) -> Any:
    """Call an MCP tool on a specific IDA instance and return structured content."""
    response = _proxy_to_instance(
        host,
        port,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        },
    )
    if "error" in response:
        raise RuntimeError(response["error"].get("message", "Unknown error"))

    result = response.get("result", {})
    if result.get("isError"):
        content = result.get("content", [])
        message = (
            content[0].get("text", "Unknown tool error")
            if content
            else "Unknown tool error"
        )
        raise RuntimeError(message)
    return result.get("structuredContent")


def _register_proxy_target(
    host: str, port: int, metadata: dict[str, Any] | None = None
) -> str:
    return _proxy_registry.register_proxy(host, port, metadata=metadata or {})


def _register_proxy_instance(instance: dict[str, Any]) -> str:
    metadata = {
        key: value for key, value in instance.items() if key not in {"host", "port"}
    }
    return _register_proxy_target(instance["host"], instance["port"], metadata)


def _set_default_proxy_target(
    host: str, port: int, metadata: dict[str, Any] | None = None
) -> None:
    global _default_proxy_target
    _default_proxy_target = (host, port)
    if metadata and (metadata.get("idb") or metadata.get("idb_path")):
        _register_proxy_target(host, port, metadata)
    set_ida_rpc(host, port)


def _get_default_proxy_target() -> tuple[str, int] | None:
    if _default_proxy_target is None:
        return None
    return _default_proxy_target


def _error_response(request_id: Any, payload: dict[str, Any]) -> JsonRpcResponse:
    return JsonRpcResponse(
        {
            "jsonrpc": "2.0",
            "error": {
                "code": -32000,
                "message": payload.get("error", "proxy_error"),
                "data": payload,
            },
            "id": request_id,
        }
    )


def dispatch_proxy(request: dict | str | bytes | bytearray) -> JsonRpcResponse | None:
    """Dispatch JSON-RPC requests to the MCP server registry."""
    if not isinstance(request, dict):
        request_obj: JsonRpcRequest = json.loads(request)
    else:
        request_obj: JsonRpcRequest = request  # type: ignore

    if request_obj["method"] == "initialize":
        return dispatch_original(request)
    if request_obj["method"].startswith("notifications/"):
        return dispatch_original(request)

    # Handle local tools (instance discovery) without proxying to IDA
    if request_obj["method"] == "tools/call":
        params = request_obj.get("params", {})
        tool_name = params.get("name", "")
        if tool_name in LOCAL_TOOLS:
            return dispatch_original(request)
        arguments = dict(params.get("arguments") or {})
        idb = arguments.get("idb")
        if idb is None:
            return _error_response(request_obj.get("id"), {"error": "missing_idb"})
        try:
            entry = _proxy_registry.resolve(idb)
        except UnknownIdbError as exc:
            return _error_response(request_obj.get("id"), exc.to_error_payload())
        try:
            return _proxy_to_instance(entry.target[0], entry.target[1], request_obj)
        except Exception as e:
            return _error_response(
                request_obj.get("id"),
                {"error": "proxy_request_failed", "detail": str(e)},
            )

    # Handle tools/list locally: always include local tools, merge IDA tools when available
    if request_obj["method"] == "tools/list":
        # Get local tools (always available)
        local_result = dispatch_original(request)
        local_tool_names = (
            {t["name"] for t in local_result.get("result", {}).get("tools", [])}
            if local_result
            else set()
        )
        # Try to get IDA tools and merge them in
        try:
            ida_result = _proxy_to_ida(request)
            if ida_result and "result" in ida_result:
                ida_tools = [
                    t
                    for t in ida_result["result"].get("tools", [])
                    if t.get("name") not in local_tool_names
                ]
                if local_result and "result" in local_result:
                    local_result["result"]["tools"] = ida_tools + local_result[
                        "result"
                    ].get("tools", [])
        except Exception:
            pass  # IDA unreachable — local tools still work
        return local_result

    if request_obj["method"] == "resources/read":
        params = request_obj.get("params", {})
        uri = params.get("uri") if isinstance(params, dict) else None
        if uri is None:
            return _error_response(request_obj.get("id"), {"error": "missing_idb"})
        idb = extract_idb_from_resource_uri(uri)
        if idb is None:
            return _error_response(request_obj.get("id"), {"error": "missing_idb"})
        try:
            entry = _proxy_registry.resolve(idb)
        except UnknownIdbError as exc:
            return _error_response(request_obj.get("id"), exc.to_error_payload())
        try:
            return _proxy_to_instance(entry.target[0], entry.target[1], request_obj)
        except Exception as e:
            return _error_response(
                request_obj.get("id"),
                {"error": "proxy_request_failed", "detail": str(e)},
            )

    try:
        return _proxy_to_ida(request)
    except Exception as e:
        full_info = traceback.format_exc()
        request_id = request_obj.get("id")
        if request_id is None:
            return None  # Notification, no response needed

        shortcut = "Ctrl+Option+M" if sys.platform == "darwin" else "Ctrl+Alt+M"
        return JsonRpcResponse(
            {
                "jsonrpc": "2.0",
                "error": {
                    "code": -32000,
                    "message": (
                        "Failed to complete request to IDA Pro. "
                        f"Did you run Edit -> Plugins -> MCP ({shortcut}) to start the server?\n"
                        "The request was not retried automatically. "
                        "If this was a mutating operation, verify IDA state before retrying.\n"
                        f"{full_info}"
                    ),
                    "data": str(e),
                },
                "id": request_id,
            }
        )


mcp.registry.dispatch = dispatch_proxy


# ============================================================================
# Local tools (handled by the proxy, not forwarded to IDA)
# ============================================================================


@mcp.tool
def list_instances() -> list[ProxyInstanceInfo]:
    """List discovered IDA Pro instances and return the IDB selector for each."""
    result = []
    for inst in discover_instances():
        reachable = probe_instance(inst["host"], inst["port"])
        idb = _register_proxy_instance(inst)
        result.append(
            {
                "idb": idb,
                **inst,
                "reachable": reachable,
                "active": _default_proxy_target == (inst["host"], inst["port"]),
            }
        )
    return result


@mcp.tool
def open_file(
    file_path: Annotated[
        str, "Absolute path to the binary file to open in a new IDA instance"
    ],
    switch: Annotated[
        bool, "Deprecated selector flag kept for compatibility; ignored"
    ] = True,
    autonomous: Annotated[
        bool, "Run in autonomous mode (-A flag), suppressing all dialogs"
    ] = False,
    new_database: Annotated[
        bool, "Force creating a new database even if one exists"
    ] = False,
    timeout: Annotated[
        int, "Seconds to wait for the new instance to register (0 = don't wait)"
    ] = 30,
) -> ProxyOpenFileResult:
    """Open a file in a new IDA instance and return its IDB selector."""
    default_target = _get_default_proxy_target()
    target_host = default_target[0] if default_target else ""
    target_port = default_target[1] if default_target else 0
    if not target_host or not probe_instance(target_host, target_port):
        target_host = ""
        target_port = 0
        for inst in discover_instances():
            if probe_instance(inst["host"], inst["port"]):
                target_host = inst["host"]
                target_port = inst["port"]
                _register_proxy_instance(inst)
                break

    if not target_host or target_port == 0:
        return {
            "success": False,
            "error": (
                "No running IDA instance is available to launch a new file. "
                "Start one instance first or specify --ida-rpc explicitly."
            ),
        }

    try:
        result = _call_ida_tool(
            target_host,
            target_port,
            "open_file",
            {
                "file_path": file_path,
                "switch": switch,
                "autonomous": autonomous,
                "new_database": new_database,
                "timeout": timeout,
            },
        )
    except Exception as e:
        return {"success": False, "error": str(e)}

    if not isinstance(result, dict):
        return {"success": True, "result": result}

    host = result.get("host")
    port = result.get("port")
    if host is not None and port is not None:
        idb = _register_proxy_target(
            host,
            port,
            {
                key: value
                for key, value in result.items()
                if key not in {"host", "port", "idb"}
            },
        )
        result["idb"] = idb
    result["switched"] = False
    return result


# ============================================================================

DEFAULT_IDA_RPC = f"http://{DEFAULT_IDA_HOST}:{DEFAULT_IDA_PORT}"


def _resolve_ida_rpc(args) -> None:
    """Resolve the IDA RPC target: explicit --ida-rpc, or auto-discovery."""
    if args.ida_rpc is not None:
        ida_rpc = urlparse(args.ida_rpc)
        if ida_rpc.hostname is None or ida_rpc.port is None:
            raise Exception(f"Invalid IDA RPC server: {args.ida_rpc}")

        ext_value = parse_qs(ida_rpc.query).get("ext", [""])[0]
        if ext_value:
            mcp._enabled_extensions.data = set(ext_value.split(","))

        _set_default_proxy_target(ida_rpc.hostname, ida_rpc.port)
        return

    instances = discover_instances()
    if len(instances) == 0:
        print(
            f"[MCP] No IDA instances discovered, using default {DEFAULT_IDA_HOST}:{DEFAULT_IDA_PORT}",
            file=sys.stderr,
        )
        _set_default_proxy_target(DEFAULT_IDA_HOST, DEFAULT_IDA_PORT)
    elif len(instances) == 1:
        inst = instances[0]
        _set_default_proxy_target(inst["host"], inst["port"], inst)
        print(
            f"[MCP] Auto-connected to: {inst['binary']} at {inst['host']}:{inst['port']}",
            file=sys.stderr,
        )
    else:
        print(f"[MCP] Found {len(instances)} IDA instances:", file=sys.stderr)
        for i, inst in enumerate(instances):
            print(
                f"  [{i}] {inst['binary']} at {inst['host']}:{inst['port']}",
                file=sys.stderr,
            )
        inst = instances[0]
        _set_default_proxy_target(inst["host"], inst["port"], inst)
        print(
            f"[MCP] Auto-selected: {inst['binary']}.",
            file=sys.stderr,
        )


def main():
    parser = argparse.ArgumentParser(description="IDA Pro MCP Server")
    parser.add_argument(
        "--install",
        nargs="?",
        const="",
        default=None,
        metavar="TARGETS",
        help="Install the MCP Server and IDA plugin. "
        "The IDA plugin is installed immediately. "
        "Optionally specify comma-separated client targets (e.g., 'claude,cursor'). "
        "Without targets, an interactive selector is shown.",
    )
    parser.add_argument(
        "--uninstall",
        nargs="?",
        const="",
        default=None,
        metavar="TARGETS",
        help="Uninstall the MCP Server and IDA plugin. "
        "The IDA plugin is uninstalled immediately. "
        "Optionally specify comma-separated client targets. "
        "Without targets, an interactive selector is shown.",
    )
    parser.add_argument(
        "--allow-ida-free",
        action="store_true",
        help="Allow installation despite IDA Free being installed",
    )
    parser.add_argument(
        "--transport",
        type=str,
        default=None,
        help="MCP transport for install: 'streamable-http' (default), 'stdio', or 'sse'. "
        "For running: use stdio (default) or pass a URL (e.g., http://127.0.0.1:8744[/mcp|/sse])",
    )
    parser.add_argument(
        "--scope",
        type=str,
        choices=["global", "project"],
        default=None,
        help="Installation scope: 'project' (current directory, default) or 'global' (user-level)",
    )
    parser.add_argument(
        "--ida-rpc",
        type=str,
        default=None,
        help=f"IDA RPC server (default: auto-discover, fallback: {DEFAULT_IDA_RPC})",
    )
    parser.add_argument(
        "--config", action="store_true", help="Generate MCP config JSON"
    )
    parser.add_argument(
        "--list-clients",
        action="store_true",
        help="List all available MCP client targets",
    )
    args = parser.parse_args()

    # Handle --list-clients independently
    if args.list_clients:
        list_available_clients()
        return

    # Resolve IDA RPC target (explicit or auto-discovery)
    _resolve_ida_rpc(args)

    is_install = args.install is not None
    is_uninstall = args.uninstall is not None

    # Validate flag combinations
    if args.scope and not (is_install or is_uninstall):
        print("--scope requires --install or --uninstall")
        return

    if is_install and is_uninstall:
        print("Cannot install and uninstall at the same time")
        return

    if is_install or is_uninstall:
        run_install_command(
            uninstall=is_uninstall,
            targets_str=args.install if is_install else args.uninstall,
            args=args,
        )
        return

    if args.config:
        print_mcp_config()
        return

    try:
        transport = args.transport or "stdio"
        if transport == "stdio":
            mcp.stdio()
        else:
            url = urlparse(transport)
            if url.hostname is None or url.port is None:
                raise Exception(f"Invalid transport URL: {args.transport}")
            # NOTE: npx -y @modelcontextprotocol/inspector for debugging
            mcp.serve(url.hostname, url.port)
            input("Server is running, press Enter or Ctrl+C to stop.")
    except (KeyboardInterrupt, EOFError):
        pass


if __name__ == "__main__":
    main()
