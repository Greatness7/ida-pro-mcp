"""Import-safe helpers for IDB-targeted resource URIs.

These helpers mirror ida_pro_mcp.resource_uri for IDA's flat plugin layout,
where the ida_mcp package is installed directly under the plugins directory.
"""

from __future__ import annotations

from urllib.parse import unquote

try:
    from ..database_registry import normalize_idb
except ImportError:
    from database_registry import normalize_idb


def idb_resource_uri(path: str) -> str:
    return f"ida://{{idb}}/{path.lstrip('/')}"


def extract_idb_from_resource_uri(uri: str) -> str | None:
    prefix = "ida://"
    if not uri.startswith(prefix):
        return None

    remainder = uri[len(prefix) :]
    idb, separator, _tail = remainder.partition("/")
    if not separator or not idb:
        return None

    return normalize_idb(unquote(idb))
