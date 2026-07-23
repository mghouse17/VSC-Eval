"""LOCAL-ONLY Sessions resource.

Performs **no HTTP** — sessions are client-side correlation objects (there is no
server session route). Ids are client-generated; timestamps are SDK-local
convenience metadata. Completion is a pure, history-preserving transition (see
`complete`). The clock is injectable for deterministic tests.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime
from typing import Any, Callable, Mapping

from voscus_sdk.exceptions import VoscusValidationError
from voscus_sdk.identifiers import generate_session_id
from voscus_sdk.logging import logger
from voscus_sdk.models.sessions import TERMINAL_SESSION_STATUSES, Session, SessionStatus

__all__ = ["SessionsResource"]


def _utc_now() -> datetime:
    return datetime.now(UTC)


class SessionsResource:
    """Create and complete local-only `Session` correlation objects."""

    __slots__ = ("_clock",)

    def __init__(self, *, clock: Callable[[], datetime] = _utc_now) -> None:
        self._clock = clock

    def start(
        self, *, agent_name: str, metadata: Mapping[str, Any] | None = None
    ) -> Session:
        """Create a new local `Session` (ACTIVE). No HTTP is performed."""
        if not isinstance(agent_name, str) or not agent_name.strip():
            raise VoscusValidationError("agent_name must be a non-empty string")
        session = Session(
            session_id=generate_session_id(),
            agent_name=agent_name,
            status=SessionStatus.ACTIVE,
            started_at=self._clock(),
            completed_at=None,
            metadata=dict(metadata or {}),  # copy — never alias the caller's dict
        )
        # Log ids/status only — never metadata contents.
        logger.info(
            "voscus_sdk.session_started",
            extra={"session_id": session.session_id, "agent_name": agent_name},
        )
        return session

    def complete(
        self, session: Session, *, status: SessionStatus = SessionStatus.ENDED
    ) -> Session:
        """Complete a local `Session` with a terminal status.

        Model-only (never a raw id). History-preserving:
        - non-terminal → a new frozen terminal model (start timestamp, agent_name,
          copied metadata preserved; only status/completed_at set);
        - already-terminal with the **same** status → the **same** model unchanged;
        - already-terminal with a **different** status → ``VoscusValidationError``.
        """
        if not isinstance(session, Session):
            raise VoscusValidationError("complete() requires a Session model, not a raw id")
        if status not in TERMINAL_SESSION_STATUSES:
            raise VoscusValidationError(
                f"session completion status must be terminal "
                f"({', '.join(sorted(s.value for s in TERMINAL_SESSION_STATUSES))})"
            )
        if session.is_terminal:
            if session.status is status:
                return session  # idempotent: same terminal status returns the same model
            raise VoscusValidationError(
                "session is already terminal in a different status; cannot re-complete"
            )
        completed = replace(session, status=status, completed_at=self._clock())
        logger.info(
            "voscus_sdk.session_completed",
            extra={"session_id": completed.session_id, "status": status.value},
        )
        return completed
