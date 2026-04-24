"""Tests for database-bound tool classification."""

import os
import sys

from ..framework import test
from ..rpc import MCP_SERVER
from ..tool_classification import DATABASE_BOUND_MODULES

try:
    from ida_pro_mcp import idalib_server  # noqa: F401
except ImportError:
    _parent = os.path.join(os.path.dirname(__file__), "..", "..")
    sys.path.insert(0, _parent)
    try:
        import idalib_server  # type: ignore  # noqa: F401
    finally:
        sys.path.remove(_parent)


@test()
def test_database_bound_modules_are_marked_and_management_tools_are_not():
    """Database-bound API modules should be marked; management/discovery tools should not."""
    failures = []
    for name, func in MCP_SERVER.tools.methods.items():
        module_name = func.__module__.rsplit(".", 1)[-1]
        marked = bool(getattr(func, "__ida_database_bound__", False))
        if module_name in DATABASE_BOUND_MODULES and not marked:
            failures.append(f"{module_name}.{name} should be database-bound")
        if module_name in {"api_discovery", "idalib_server"} and marked:
            failures.append(f"{module_name}.{name} should be management-only")

    assert not failures, "\n".join(failures)
