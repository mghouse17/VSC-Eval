"""Typed server-persisted Session lifecycle model."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Mapping

from voscus_sdk.exceptions import VoscusValidationError
from voscus_sdk.models.common import ResponseMeta, as_mapping, parse_datetime, parse_enum

__all__ = [
    "ActiveRun",
    "SessionStatus",
    "Session",
    "SessionListItem",
    "TERMINAL_SESSION_STATUSES",
]


def _count(data: Mapping[str, Any], field_name: str) -> int | None:
    """A child count: a non-negative int, or None when the server omitted it.

    Absent means "this server does not report it" -- the counts arrived after
    the first Session listing shipped, so a client must keep working against a
    server that predates them. Absent is NOT coerced to 0: that would be a
    claim about the data rather than about the server.

    ``bool`` is refused explicitly. It is an ``int`` subclass, so ``True`` would
    otherwise sail through as the count 1.
    """
    value = data.get(field_name)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise VoscusValidationError(f"{field_name} must be an integer")
    if value < 0:
        raise VoscusValidationError(f"{field_name} must not be negative")
    return value


class SessionStatus(str, Enum):
    """Persisted Session lifecycle states."""
    PENDING = "pending"
    ACTIVE = "active"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    EXPIRED = "expired"


TERMINAL_SESSION_STATUSES: frozenset[SessionStatus] = frozenset(
    {SessionStatus.COMPLETED, SessionStatus.FAILED, SessionStatus.CANCELLED,
     SessionStatus.EXPIRED}
)


@dataclass(frozen=True, slots=True)
class Session:  # pylint: disable=too-many-instance-attributes
    """Authenticated server-owned session record."""

    session_id: str
    agent_name: str
    status: SessionStatus
    started_at: datetime
    completed_at: datetime | None = None
        # Derived server-side from committed Voscus records -- never sent by
        # the caller and never computed here. Optional with a None default so a
        # response from a server predating the field still parses.
    last_activity_at: datetime | None = None
    failure_code: str | None = None
    failure_summary: str | None = None
    summary: str | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)
    meta: ResponseMeta | None = None

    @classmethod
    def from_response(cls, body: Any, *, meta: ResponseMeta) -> "Session":
        data = as_mapping(body, field="session")
        session_id = data.get("session_id")
        agent_name = data.get("agent_name")
        metadata = data.get("metadata", {})
        if not isinstance(session_id, str) or not session_id:
            raise VoscusValidationError("session_id must be a non-empty string")
        if not isinstance(agent_name, str) or not agent_name:
            raise VoscusValidationError("agent_name must be a non-empty string")
        if not isinstance(metadata, Mapping):
            raise VoscusValidationError("metadata must be an object")
        started = parse_datetime(data.get("started_at"), field="started_at", allow_none=False)
        assert started is not None
        return cls(
            session_id=session_id, agent_name=agent_name,
            status=parse_enum(SessionStatus, data.get("status"), field="status"),
            started_at=started,
            completed_at=parse_datetime(data.get("completed_at"), field="completed_at"),
            last_activity_at=parse_datetime(
                data.get("last_activity_at"), field="last_activity_at",
            ),
            failure_code=data.get("failure_code"),
            failure_summary=data.get("failure_summary"),
            summary=data.get("summary"),
            metadata=dict(metadata), meta=meta,
        )

    @property
    def is_terminal(self) -> bool:
        return self.status in TERMINAL_SESSION_STATUSES


@dataclass(frozen=True, slots=True)
class ActiveRun:
    """The representative open Run reported beside a Session in a listing.

    One Run, not the set: ``SessionListItem.active_run_count`` carries how many
    there are. Concurrent Runs are fully supported, so this is the newest open
    one, never "the" Run.
    """

    run_id: str
    status: str
    objective: str | None = None
    started_at: datetime | None = None
    last_activity_at: datetime | None = None

    @classmethod
    def from_payload(cls, body: Any) -> "ActiveRun | None":
        if body is None:
            return None
        data = as_mapping(body, field="active_run")
        run_id = data.get("run_id")
        status = data.get("status")
        if not isinstance(run_id, str) or not run_id:
            raise VoscusValidationError("run_id must be a non-empty string")
        if not isinstance(status, str) or not status:
            raise VoscusValidationError("status must be a non-empty string")
        return cls(
            run_id=run_id, status=status, objective=data.get("objective"),
            started_at=parse_datetime(data.get("started_at"), field="started_at"),
            last_activity_at=parse_datetime(
                data.get("last_activity_at"), field="last_activity_at",
            ),
        )


@dataclass(frozen=True, slots=True)
class SessionListItem:  # pylint: disable=too-many-instance-attributes
    """One Session from ``GET /sessions``, with its child summary.

    A separate model from :class:`Session` because the two really are different
    shapes, and collapsing them would lie in both directions: a list entry
    carries child counts and no ``metadata``, while a detail body carries
    ``metadata`` and no counts.

    **The counts are this caller's view.** Every one is filtered to the
    authenticated agent, so another agent's Runs under a shared Session are not
    included. ``last_activity_at`` is deliberately NOT filtered that way -- it is
    an entity fact covering all trusted work on the Session, which is what lets
    the operator surfaces report the same instant. Every count is optional, so a
    response from a server predating them still parses.
    """

    session_id: str
    status: SessionStatus
    started_at: datetime
    completed_at: datetime | None = None
    last_activity_at: datetime | None = None
    failure_code: str | None = None
    failure_summary: str | None = None
    summary: str | None = None
    run_count: int | None = None
    active_run_count: int | None = None
    action_count: int | None = None
    decision_count: int | None = None
    execution_count: int | None = None
    final_outcome: SessionStatus | None = None
    active_run: ActiveRun | None = None
    meta: ResponseMeta | None = None

    @classmethod
    def from_response(cls, body: Any, *, meta: ResponseMeta) -> "SessionListItem":
        data = as_mapping(body, field="session")
        session_id = data.get("session_id")
        if not isinstance(session_id, str) or not session_id:
            raise VoscusValidationError("session_id must be a non-empty string")
        started = parse_datetime(
            data.get("started_at"), field="started_at", allow_none=False,
        )
        assert started is not None
        outcome = data.get("final_outcome")
        return cls(
            session_id=session_id,
            status=parse_enum(SessionStatus, data.get("status"), field="status"),
            started_at=started,
            completed_at=parse_datetime(data.get("completed_at"), field="completed_at"),
            last_activity_at=parse_datetime(
                data.get("last_activity_at"), field="last_activity_at",
            ),
            failure_code=data.get("failure_code"),
            failure_summary=data.get("failure_summary"),
            summary=data.get("summary"),
            run_count=_count(data, "run_count"),
            active_run_count=_count(data, "active_run_count"),
            action_count=_count(data, "action_count"),
            decision_count=_count(data, "decision_count"),
            execution_count=_count(data, "execution_count"),
            # Null while the Session is open, and never inferred from children.
            final_outcome=(
                None if outcome is None
                else parse_enum(SessionStatus, outcome, field="final_outcome")
            ),
            active_run=ActiveRun.from_payload(data.get("active_run")),
            meta=meta,
        )

    @property
    def is_terminal(self) -> bool:
        return self.status in TERMINAL_SESSION_STATUSES
