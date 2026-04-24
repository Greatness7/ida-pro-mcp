"""Discovery API - enumerate IDA instances and launch new ones."""

import os
import subprocess
import sys
import threading
import time
from typing import Annotated, Any, TypedDict

try:
    from ..database_registry import normalize_idb
except ImportError:
    from database_registry import normalize_idb
try:
    from ..resource_uri import extract_idb_from_resource_uri
except ImportError:
    from .resource_uri import extract_idb_from_resource_uri
from .discovery import discover_instances, probe_instance
from .rpc import MCP_SERVER, tool
from .tool_classification import is_database_bound_tool


class InstanceListItem(TypedDict, total=False):
    idb: str
    host: str
    port: int
    pid: int
    binary: str
    idb_path: str
    started_at: str
    reachable: bool
    active: bool


class OpenFileResult(TypedDict, total=False):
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


_LOCAL_PORT: int | None = None
_LOCAL_HOST: str = "127.0.0.1"
_LOCAL_IDB: str | None = None

_request_context = threading.local()
_LOCAL_TOOL_NAMES = {"list_instances", "open_file"}
PROXY_HEADER = "X-MCP-Proxied"


def set_local_instance(host: str, port: int):
    """Called by the plugin loader after server starts."""
    global _LOCAL_HOST, _LOCAL_PORT, _LOCAL_IDB
    _LOCAL_HOST = host
    _LOCAL_PORT = port
    _LOCAL_IDB = None


def set_request_proxied(proxied: bool):
    """Called by HTTP handler to mark the current request as proxied."""
    _request_context.proxied = proxied


def is_request_proxied() -> bool:
    """Check if the current request was forwarded from another instance."""
    return getattr(_request_context, "proxied", False)


def _instance_idb(instance: dict[str, Any]) -> str:
    return normalize_idb(instance["idb_path"])


def get_local_idb() -> str | None:
    global _LOCAL_IDB
    if _LOCAL_IDB is not None:
        return _LOCAL_IDB
    if _LOCAL_PORT is None:
        return None
    for inst in discover_instances():
        if inst["host"] == _LOCAL_HOST and inst["port"] == _LOCAL_PORT:
            _LOCAL_IDB = _instance_idb(inst)
            return _LOCAL_IDB

    try:
        import idc

        _LOCAL_IDB = normalize_idb(idc.get_idb_path())
    except Exception:
        return None
    return _LOCAL_IDB


def _tool_error_response(payload: dict[str, Any]) -> dict:
    import json

    return {
        "content": [{"type": "text", "text": json.dumps(payload)}],
        "isError": True,
    }


def _resource_error_response(uri: str, payload: dict[str, Any]) -> dict:
    import json

    return {
        "contents": [
            {
                "uri": uri,
                "mimeType": "application/json",
                "text": json.dumps(payload),
            }
        ],
        "isError": True,
    }


def _install_database_dispatch() -> None:
    if getattr(MCP_SERVER, "_plugin_database_hooks_installed", False):
        return

    original_tools_call = MCP_SERVER.registry.methods["tools/call"]
    original_resources_read = MCP_SERVER.registry.methods["resources/read"]

    def tools_call_with_database(
        name: str, arguments: dict | None = None, _meta: dict | None = None
    ) -> dict:
        tool_fn = MCP_SERVER.tools.methods.get(name)
        if tool_fn is None or not is_database_bound_tool(tool_fn, name):
            return original_tools_call(name, arguments, _meta)

        args = dict(arguments or {})
        idb = args.pop("idb", None)
        local_idb = get_local_idb()
        if idb is None:
            return _tool_error_response({"error": "missing_idb"})
        if local_idb is None or normalize_idb(idb) != local_idb:
            return _tool_error_response(
                {
                    "error": "unknown_idb",
                    "idb": normalize_idb(idb),
                    "hint": "this plugin instance can only serve its local IDB",
                }
            )

        return original_tools_call(name, args, _meta)

    def resources_read_with_database(uri: str, _meta: dict | None = None) -> dict:
        idb = extract_idb_from_resource_uri(uri)
        local_idb = get_local_idb()
        if idb is None:
            return _resource_error_response(uri, {"error": "missing_idb"})
        if local_idb is None or idb != local_idb:
            return _resource_error_response(
                uri,
                {
                    "error": "unknown_idb",
                    "idb": idb,
                    "hint": "this plugin instance can only serve its local IDB",
                },
            )
        return original_resources_read(uri, _meta)

    MCP_SERVER.registry.methods["tools/call"] = tools_call_with_database
    MCP_SERVER.registry.methods["resources/read"] = resources_read_with_database
    setattr(MCP_SERVER, "_plugin_database_hooks_installed", True)


@tool
def list_instances() -> list[InstanceListItem]:
    """List all discovered IDA instances with the IDB selector for each."""
    instances = discover_instances()
    result = []
    local_idb = get_local_idb()
    for inst in instances:
        reachable = probe_instance(inst["host"], inst["port"])
        idb = _instance_idb(inst)
        result.append(
            {
                "idb": idb,
                **inst,
                "reachable": reachable,
                "active": idb == local_idb,
            }
        )
    return result


def _find_existing_idb(file_path: str) -> str | None:
    """Check if an IDB already exists for the given binary.

    IDA creates .idb (32-bit) or .i64 (64-bit) files next to the binary.
    Opening the IDB directly skips the packed/unpacked dialog.
    """
    base = os.path.splitext(file_path)[0]
    # Prefer .i64 (64-bit) over .idb (32-bit)
    for ext in (".i64", ".idb"):
        idb_path = base + ext
        if os.path.isfile(idb_path):
            return idb_path
    return None


@tool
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
) -> OpenFileResult:
    """Open a file in a new IDA instance and return its discovered IDB selector."""
    if not os.path.isfile(file_path):
        return {"success": False, "error": f"File not found: {file_path}"}

    # Get the IDA executable from the currently running instance
    ida_exe = sys.executable
    if not os.path.isfile(ida_exe):
        return {"success": False, "error": f"Cannot find IDA executable: {ida_exe}"}

    # Determine what to open: existing IDB or raw binary
    target = file_path
    if not new_database:
        existing_idb = _find_existing_idb(file_path)
        if existing_idb:
            target = existing_idb

    args = [ida_exe]
    if autonomous:
        args.append("-A")
    if new_database:
        args.append("-c")  # Force new database
    args.append(target)

    # Snapshot current instances before launch
    before = {(i["host"], i["port"]) for i in discover_instances()}

    try:
        subprocess.Popen(
            args,
            creationflags=subprocess.DETACHED_PROCESS
            | subprocess.CREATE_NEW_PROCESS_GROUP
            if sys.platform == "win32"
            else 0,
        )
    except Exception as e:
        return {"success": False, "error": f"Failed to launch IDA: {e}"}

    if timeout == 0:
        return {
            "success": True,
            "switched": False,
            "message": "IDA launched, not waiting for registration",
        }

    # Poll for the new instance to register
    deadline = time.monotonic() + timeout
    new_instance = None
    while time.monotonic() < deadline:
        time.sleep(1)
        current = discover_instances()
        for inst in current:
            key = (inst["host"], inst["port"])
            if key not in before:
                new_instance = inst
                break
        if new_instance:
            break

    if not new_instance:
        return {
            "success": True,
            "switched": False,
            "message": (
                f"IDA launched but did not register within {timeout}s. "
                "Use list_instances to check later."
            ),
        }

    idb = _instance_idb(new_instance)
    return {
        "success": True,
        "idb": idb,
        "idb_path": new_instance["idb_path"],
        "host": new_instance["host"],
        "port": new_instance["port"],
        "binary": new_instance["binary"],
        "pid": new_instance["pid"],
        "switched": False,
    }


_install_database_dispatch()
