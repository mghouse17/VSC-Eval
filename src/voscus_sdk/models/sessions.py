"""Typed server-persisted Session lifecycle model."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Mapping

from voscus_sdk.exceptions import VoscusValidationError
from voscus_sdk.models.common import ResponseMeta, as_mapping, parse_datetime, parse_enum

__all__ = ["SessionStatus", "Session", "TERMINAL_SESSION_STATUSES"]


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
