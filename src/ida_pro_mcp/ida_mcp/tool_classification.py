from __future__ import annotations

from typing import Any


IDB_DESCRIPTION = (
    "IDB file name returned by list_instances, idalib_open, or idalib_list"
)

IDB_SCHEMA = {
    "type": "string",
    "description": IDB_DESCRIPTION,
}

DATABASE_BOUND_MODULES = {
    "api_analysis",
    "api_composite",
    "api_core",
    "api_debug",
    "api_memory",
    "api_modify",
    "api_python",
    "api_stack",
    "api_survey",
    "api_types",
}

MANAGEMENT_TOOL_NAMES = {
    "list_instances",
    "open_file",
    "idalib_open",
    "idalib_close",
    "idalib_list",
    "idalib_save",
    "idalib_health",
    "idalib_warmup",
}


def _module_name(func: Any) -> str:
    return getattr(func, "__module__", "").rsplit(".", 1)[-1]


def is_database_bound_tool(func: Any, func_name: str | None = None) -> bool:
    explicit = getattr(func, "__ida_database_bound__", None)
    if explicit is not None:
        return bool(explicit)

    name = func_name or getattr(func, "__name__", "")
    if name in MANAGEMENT_TOOL_NAMES:
        return False

    return _module_name(func) in DATABASE_BOUND_MODULES


def mark_database_bound(func: Any) -> Any:
    setattr(func, "__ida_database_bound__", True)
    return func
