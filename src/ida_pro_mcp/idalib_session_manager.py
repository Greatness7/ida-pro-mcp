"""IDALib Session Manager - Multi-binary management for headless MCP server

This module provides session management for multiple IDA databases in idalib mode.
Each session represents an opened binary with its own IDA database instance.
"""

import uuid
import threading
import logging
from pathlib import Path
from typing import Dict, Optional, Any
from dataclasses import dataclass, field
from datetime import datetime

import idapro
import ida_auto
import idc

from ida_pro_mcp.database_registry import (
    DatabaseRegistry,
    UnknownIdbError,
    normalize_idb,
)

logger = logging.getLogger(__name__)


@dataclass
class IDASession:
    """Represents a single IDA database session"""

    idb: str
    idb_path: Path
    session_id: str
    input_path: Path
    created_at: datetime = field(default_factory=datetime.now)
    last_accessed: datetime = field(default_factory=datetime.now)
    is_analyzing: bool = False
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        """Convert session to dictionary format"""
        return {
            "idb": self.idb,
            "idb_path": str(self.idb_path),
            "session_id": self.session_id,
            "input_path": str(self.input_path),
            "filename": self.input_path.name,
            "created_at": self.created_at.isoformat(),
            "last_accessed": self.last_accessed.isoformat(),
            "is_analyzing": self.is_analyzing,
            "metadata": self.metadata,
        }


class IDASessionManager:
    """Manages multiple IDA database sessions for idalib mode.

    Design:
    - `_sessions` stores all known session metadata.
    - `_active_session_id` tracks the database currently opened in the idalib process.
    """

    def __init__(self):
        self._sessions: Dict[str, IDASession] = {}
        self._active_session_id: Optional[str] = None
        self._registry = DatabaseRegistry()
        self._lock = threading.RLock()
        self._request_lock = threading.Lock()
        self._request_lock_wait_ms_total = 0.0
        logger.info("IDASessionManager initialized")

    def open_database(
        self,
        input_path: Path | str,
        run_auto_analysis: bool = True,
        session_id: Optional[str] = None,
    ) -> str:
        input_path = Path(input_path)

        if not input_path.exists():
            raise FileNotFoundError(f"Input file not found: {input_path}")

        with self._lock:
            resolved_input_path = input_path.resolve()
            for session in self._sessions.values():
                if (
                    session.input_path.resolve() == resolved_input_path
                    or session.idb_path.resolve() == resolved_input_path
                ):
                    logger.info("Binary already open in database: %s", session.idb)
                    session.last_accessed = datetime.now()
                    return session.idb

            if session_id is None:
                session_id = str(uuid.uuid4())[:8]
            elif session_id in self._sessions:
                raise ValueError(f"Session already exists: {session_id}")

            logger.info("Opening database: %s (session: %s)", input_path, session_id)
            self._activate_database_path(str(input_path), run_auto_analysis)
            idb_path = Path(idc.get_idb_path() or str(input_path))
            idb = normalize_idb(idb_path)

            registered_idb = self._registry.register_idalib(
                session_id,
                metadata={
                    "idb": idb,
                    "idb_path": str(idb_path),
                    "input_path": str(input_path),
                    "filename": input_path.name,
                },
            )
            session = IDASession(
                idb=registered_idb,
                idb_path=idb_path,
                session_id=session_id,
                input_path=input_path,
                is_analyzing=run_auto_analysis,
            )
            self._sessions[session_id] = session
            self._active_session_id = session_id

            if run_auto_analysis:
                logger.debug(
                    "Waiting for auto-analysis to complete (database: %s)",
                    registered_idb,
                )
                ida_auto.auto_wait()
                session.is_analyzing = False
                logger.info("Auto-analysis completed (database: %s)", registered_idb)

            logger.info("Database created: %s for %s", registered_idb, input_path.name)
            return registered_idb

    def open_binary(
        self,
        input_path: Path | str,
        run_auto_analysis: bool = True,
        session_id: Optional[str] = None,
    ) -> str:
        """Open a binary file and create a new session

        Args:
            input_path: Path to the binary file
            run_auto_analysis: Whether to run auto-analysis
            session_id: Optional custom session ID (auto-generated if not provided)

        Returns:
            Session ID for the opened binary

        Raises:
            FileNotFoundError: If the input file doesn't exist
            RuntimeError: If failed to open the database
        """
        idb = self.open_database(
            input_path,
            run_auto_analysis=run_auto_analysis,
            session_id=session_id,
        )
        session = self.resolve_idb(idb)
        return session.session_id

    def close_session(self, session_id: str) -> bool:
        """Close a specific session and its database

        Args:
            session_id: Session ID to close

        Returns:
            True if closed successfully, False if session not found
        """
        with self._lock:
            if session_id not in self._sessions:
                logger.warning(f"Session not found: {session_id}")
                return False

            session = self._sessions[session_id]
            logger.info(f"Closing session: {session_id} ({session.input_path.name})")

            # If this is the active in-process database, close it.
            if self._active_session_id == session_id:
                idapro.close_database()
                self._active_session_id = None

            # Remove session
            self._registry.invalidate(session.idb)
            del self._sessions[session_id]
            logger.info(f"Session closed: {session_id}")
            return True

    def close_idb(self, idb: str) -> bool:
        session = self.resolve_idb(idb)
        return self.close_session(session.session_id)

    def resolve_idb(self, idb: str) -> IDASession:
        with self._lock:
            entry = self._registry.resolve(idb)
            if entry.kind != "idalib":
                raise UnknownIdbError(idb)
            session = self._sessions.get(entry.target)
            if session is None:
                self._registry.invalidate(idb)
                raise UnknownIdbError(idb)
            session.last_accessed = datetime.now()
            return session

    def activate_idb(self, idb: str) -> IDASession:
        with self._lock:
            session = self.resolve_idb(idb)
            self._activate_session_locked(session.session_id)
            session.last_accessed = datetime.now()
            return session

    def list_sessions(self) -> list[dict]:
        with self._lock:
            return [
                {
                    **session.to_dict(),
                    "is_active": session.session_id == self._active_session_id,
                }
                for session in self._sessions.values()
            ]

    def get_session(self, session_id: str) -> Optional[IDASession]:
        """Get a specific session by ID

        Args:
            session_id: Session ID to retrieve

        Returns:
            Session object or None if not found
        """
        with self._lock:
            return self._sessions.get(session_id)

    def close_all_sessions(self):
        """Close all sessions and databases"""
        with self._lock:
            logger.info(f"Closing all {len(self._sessions)} sessions")

            if self._active_session_id is not None:
                idapro.close_database()
                self._active_session_id = None

            for session in list(self._sessions.values()):
                self._registry.invalidate(session.idb)
            self._sessions.clear()
            logger.info("All sessions closed")

    def _activate_session_locked(self, session_id: str) -> None:
        if self._active_session_id == session_id:
            return
        session = self._sessions.get(session_id)
        if session is None:
            raise ValueError(f"Session not found: {session_id}")
        self._activate_database_path(str(session.input_path), run_auto_analysis=False)
        self._active_session_id = session_id
        logger.info("Activated session %s (%s)", session_id, session.input_path.name)

    def _activate_database_path(self, input_path: str, run_auto_analysis: bool) -> None:
        if self._active_session_id is not None:
            logger.debug("Closing active database before opening %s", input_path)
            idapro.close_database()
            self._active_session_id = None

        if idapro.open_database(input_path, run_auto_analysis=run_auto_analysis):
            raise RuntimeError(f"Failed to open database: {input_path}")


# Global session manager instance
_session_manager: Optional[IDASessionManager] = None


def get_session_manager() -> IDASessionManager:
    """Get the global session manager instance

    Returns:
        Global IDASessionManager instance
    """
    global _session_manager
    if _session_manager is None:
        _session_manager = IDASessionManager()
    return _session_manager
