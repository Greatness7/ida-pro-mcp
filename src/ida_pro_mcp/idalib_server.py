import argparse
import json
import logging
import signal
import sys
import time
from pathlib import Path
from typing import Annotated, Any, Optional, TypedDict

# idapro must go first to initialize idalib
import idapro
import ida_loader

from ida_pro_mcp.ida_mcp import MCP_SERVER, MCP_UNSAFE
from ida_pro_mcp.ida_mcp.api_core import (
    ServerHealthResult,
    ServerWarmupResult,
    server_health,
    server_warmup,
)
from ida_pro_mcp.database_registry import UnknownIdbError
from ida_pro_mcp.ida_mcp.profile import apply_profile, load_profile
from ida_pro_mcp.ida_mcp.rpc import tool
from ida_pro_mcp.ida_mcp.tool_classification import is_database_bound_tool
from ida_pro_mcp.idalib_session_manager import get_session_manager
from ida_pro_mcp.resource_uri import extract_idb_from_resource_uri


class IdalibSessionInfo(TypedDict):
    idb: str
    idb_path: str
    session_id: str
    input_path: str
    filename: str
    created_at: str
    last_accessed: str
    is_analyzing: bool
    metadata: dict[str, Any]
    is_active: bool


class IdalibOpenResult(TypedDict, total=False):
    success: bool
    idb: str
    session: IdalibSessionInfo
    message: str
    error: str


class IdalibCloseResult(TypedDict, total=False):
    success: bool
    idb: str
    message: str
    error: str


class IdalibListResult(TypedDict, total=False):
    sessions: list[IdalibSessionInfo]
    count: int
    error: str


class IdalibSaveResult(TypedDict, total=False):
    ok: bool
    idb: str
    path: str
    error: str | None


class IdalibHealthResult(TypedDict, total=False):
    ready: bool
    session: IdalibSessionInfo | None
    health: ServerHealthResult | None
    error: str | None


class IdalibWarmupResult(TypedDict, total=False):
    ready: bool
    session: IdalibSessionInfo | None
    warmup: ServerWarmupResult | None
    error: str | None


logger = logging.getLogger(__name__)

IDALIB_MANAGEMENT_TOOLS = {
    "idalib_open",
    "idalib_close",
    "idalib_list",
    "idalib_save",
    "idalib_health",
    "idalib_warmup",
}


def _tool_error_response(payload: dict[str, Any]) -> dict:
    return {
        "content": [{"type": "text", "text": json.dumps(payload)}],
        "isError": True,
    }


def _resource_error_response(uri: str, payload: dict[str, Any]) -> dict:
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


def _acquire_request_lock(manager) -> None:
    wait_started = time.perf_counter()
    manager._request_lock.acquire()
    manager._request_lock_wait_ms_total += (time.perf_counter() - wait_started) * 1000.0


def _install_database_dispatch() -> None:
    if getattr(MCP_SERVER, "_idalib_database_hooks_installed", False):
        return

    original_tools_call = MCP_SERVER.registry.methods["tools/call"]
    original_resources_read = MCP_SERVER.registry.methods["resources/read"]

    def tools_call_with_database(
        name: str, arguments: Optional[dict] = None, _meta: Optional[dict] = None
    ) -> dict:
        tool_fn = MCP_SERVER.tools.methods.get(name)
        if tool_fn is None or not is_database_bound_tool(tool_fn, name):
            return original_tools_call(name, arguments, _meta)

        args = dict(arguments or {})
        idb = args.pop("idb", None)
        if idb is None:
            return _tool_error_response({"error": "missing_idb"})

        manager = get_session_manager()
        _acquire_request_lock(manager)
        try:
            manager.activate_idb(idb)
            return original_tools_call(name, args, _meta)
        except UnknownIdbError as exc:
            return _tool_error_response(exc.to_error_payload())
        finally:
            manager._request_lock.release()

    def resources_read_with_database(uri: str, _meta: Optional[dict] = None) -> dict:
        idb = extract_idb_from_resource_uri(uri)
        if idb is None:
            return _resource_error_response(uri, {"error": "missing_idb"})

        manager = get_session_manager()
        _acquire_request_lock(manager)
        try:
            manager.activate_idb(idb)
            return original_resources_read(uri, _meta)
        except UnknownIdbError as exc:
            return _resource_error_response(uri, exc.to_error_payload())
        finally:
            manager._request_lock.release()

    MCP_SERVER.registry.methods["tools/call"] = tools_call_with_database
    MCP_SERVER.registry.methods["resources/read"] = resources_read_with_database
    setattr(MCP_SERVER, "_idalib_database_hooks_installed", True)


def _with_database_lock(idb: str, callback):
    manager = get_session_manager()
    _acquire_request_lock(manager)
    try:
        session = manager.activate_idb(idb)
        return session, callback(session)
    finally:
        manager._request_lock.release()


@tool
def idalib_open(
    input_path: Annotated[str, "Path to the binary file to analyze"],
    run_auto_analysis: Annotated[bool, "Run automatic analysis on the binary"] = True,
    session_id: Annotated[
        Optional[str], "Custom internal session ID (auto-generated if not provided)"
    ] = None,
) -> IdalibOpenResult:
    """Open a binary and return its IDB selector."""

    try:
        manager = get_session_manager()
        idb = manager.open_database(
            Path(input_path),
            run_auto_analysis=run_auto_analysis,
            session_id=session_id,
        )
        session = manager.resolve_idb(idb)
        return {
            "success": True,
            "idb": idb,
            "session": session.to_dict(),
            "message": f"Binary opened: {session.idb}",
        }
    except (FileNotFoundError, RuntimeError, ValueError) as exc:
        return {"success": False, "error": str(exc)}
    except Exception as exc:
        return {"success": False, "error": f"Unexpected error: {exc}"}


@tool
def idalib_close(
    idb: Annotated[str, "IDB file name to close"],
) -> IdalibCloseResult:
    """Close a database by IDB file name."""

    try:
        manager = get_session_manager()
        if manager.close_idb(idb):
            return {
                "success": True,
                "idb": idb,
                "message": f"Database closed: {idb}",
            }
        return {
            "success": False,
            "idb": idb,
            "error": f"Database not found: {idb}",
        }
    except UnknownIdbError as exc:
        return {"success": False, "idb": idb, "error": str(exc)}
    except Exception as exc:
        return {"success": False, "idb": idb, "error": str(exc)}


@tool
def idalib_list() -> IdalibListResult:
    """List all open idalib databases and their opaque identifiers."""

    try:
        manager = get_session_manager()
        sessions = manager.list_sessions()
        return {"sessions": sessions, "count": len(sessions)}
    except Exception as exc:
        return {"error": f"Failed to list sessions: {exc}"}


@tool
def idalib_save(
    idb: Annotated[str, "IDB file name to save"],
    path: Annotated[str, "Optional destination path (default: current IDB path)"] = "",
) -> IdalibSaveResult:
    """Save a database selected by IDB file name."""

    try:

        def do_save(_session):
            save_path = path.strip() if path else ""
            if not save_path:
                save_path = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
            if not save_path:
                return {"ok": False, "path": "", "error": "Could not resolve IDB path"}

            ok = bool(ida_loader.save_database(save_path, 0))
            return {
                "ok": ok,
                "path": save_path,
                "error": None if ok else "save_database returned false",
            }

        _session, result = _with_database_lock(idb, do_save)
        return {"idb": idb, **result}
    except UnknownIdbError as exc:
        return {"ok": False, "idb": idb, "path": "", "error": str(exc)}
    except Exception as exc:
        return {"ok": False, "idb": idb, "path": "", "error": str(exc)}


@tool
def idalib_health(
    idb: Annotated[Optional[str], "Optional IDB file name to probe"] = None,
) -> IdalibHealthResult:
    """Return readiness information for idalib, optionally scoped to one database."""

    try:
        manager = get_session_manager()
        target_idb = idb
        if target_idb is None:
            sessions = manager.list_sessions()
            if len(sessions) == 1:
                target_idb = sessions[0]["idb"]
            else:
                return {
                    "ready": bool(sessions),
                    "session": None,
                    "health": None,
                    "error": None if sessions else "No open databases",
                }

        def do_health(_session):
            return server_health()

        session, health = _with_database_lock(target_idb, do_health)
        return {
            "ready": bool(
                isinstance(health, dict)
                and health.get("status", "ok") == "ok"
                and not health.get("error")
            ),
            "session": session.to_dict(),
            "health": health,
            "error": None,
        }
    except UnknownIdbError as exc:
        return {"ready": False, "session": None, "health": None, "error": str(exc)}
    except Exception as exc:
        return {"ready": False, "session": None, "health": None, "error": str(exc)}


@tool
def idalib_warmup(
    idb: Annotated[str, "IDB file name to warm up"],
    wait_auto_analysis: Annotated[bool, "Wait for auto analysis queue"] = True,
    build_caches: Annotated[bool, "Build core caches"] = True,
    init_hexrays: Annotated[bool, "Initialize Hex-Rays plugin"] = True,
) -> IdalibWarmupResult:
    """Warm up one database selected by IDB file name."""

    try:

        def do_warmup(_session):
            return server_warmup(
                wait_auto_analysis=wait_auto_analysis,
                build_caches=build_caches,
                init_hexrays=init_hexrays,
            )

        session, warmup = _with_database_lock(idb, do_warmup)
        return {
            "ready": bool(warmup.get("ok")),
            "session": session.to_dict(),
            "warmup": warmup,
            "error": None,
        }
    except UnknownIdbError as exc:
        return {"ready": False, "session": None, "warmup": None, "error": str(exc)}
    except Exception as exc:
        return {"ready": False, "session": None, "warmup": None, "error": str(exc)}


def main():
    parser = argparse.ArgumentParser(description="MCP server for IDA Pro via idalib")
    parser.add_argument(
        "--verbose", "-v", action="store_true", help="Show debug messages"
    )
    parser.add_argument(
        "--host",
        type=str,
        default="127.0.0.1",
        help="Host to listen on, default: 127.0.0.1",
    )
    parser.add_argument(
        "--port", type=int, default=8745, help="Port to listen on, default: 8745"
    )
    parser.add_argument(
        "--unsafe", action="store_true", help="Enable unsafe functions (DANGEROUS)"
    )
    parser.add_argument(
        "--profile",
        type=Path,
        default=None,
        metavar="PATH",
        help=(
            "Restrict exposed tools to those listed in a profile file "
            "(one name per line, # for comments). idalib_* management tools "
            "are always kept."
        ),
    )
    parser.add_argument(
        "input_path",
        type=Path,
        nargs="?",
        help="Path to the input file to analyze (optional).",
    )
    args = parser.parse_args()

    if args.verbose:
        log_level = logging.DEBUG
        idapro.enable_console_messages(True)
    else:
        log_level = logging.INFO
        idapro.enable_console_messages(False)

    logging.basicConfig(level=log_level)
    logging.getLogger().setLevel(log_level)

    session_manager = get_session_manager()

    if args.input_path is not None:
        if not args.input_path.exists():
            raise FileNotFoundError(f"Input file not found: {args.input_path}")

        logger.info("opening initial database: %s", args.input_path)
        idb = session_manager.open_database(
            args.input_path,
            run_auto_analysis=True,
        )
        logger.info("Initial database created: %s", idb)
    else:
        logger.info(
            "No initial binary specified. Use idalib_open() to load binaries dynamically."
        )

    def cleanup_and_exit(signum, frame):
        logger.info("Shutting down...")
        logger.info("Closing all IDA sessions...")
        session_manager.close_all_sessions()
        logger.info("All sessions closed.")
        sys.exit(0)

    signal.signal(signal.SIGINT, cleanup_and_exit)
    signal.signal(signal.SIGTERM, cleanup_and_exit)

    if not args.unsafe:
        for name in MCP_UNSAFE:
            MCP_SERVER.tools.methods.pop(name, None)
        if MCP_UNSAFE:
            logger.info("Unsafe tools disabled (start with --unsafe to enable)")

    if args.profile is not None:
        try:
            whitelist = load_profile(args.profile)
        except (OSError, UnicodeDecodeError) as exc:
            raise SystemExit(f"Failed to read profile '{args.profile}': {exc}")
        kept, unknown = apply_profile(
            MCP_SERVER.tools.methods,
            whitelist,
            protected=IDALIB_MANAGEMENT_TOOLS,
        )
        if unknown:
            logger.warning(
                "Profile references unknown tool(s) (ignored): %s", ", ".join(unknown)
            )
        logger.info(
            "Profile applied: %d whitelisted + %d management tool(s) active",
            len(kept),
            len(IDALIB_MANAGEMENT_TOOLS),
        )

    _install_database_dispatch()

    MCP_SERVER.serve(host=args.host, port=args.port, background=False)


if __name__ == "__main__":
    main()
