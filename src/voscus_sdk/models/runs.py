"""Typed server-persisted Run lifecycle model."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Mapping

from voscus_sdk.exceptions import VoscusValidationError
from voscus_sdk.models.common import ResponseMeta, as_mapping, parse_datetime, parse_enum

__all__ = ["RunStatus", "Run", "TERMINAL_RUN_STATUSES"]


class RunStatus(str, Enum):
    """Persisted Run lifecycle states."""
    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed_out"


TERMINAL_RUN_STATUSES: frozenset[RunStatus] = frozenset(
    {RunStatus.SUCCEEDED, RunStatus.FAILED, RunStatus.CANCELLED, RunStatus.TIMED_OUT}
)


@dataclass(frozen=True, slots=True)
class Run:  # pylint: disable=too-many-instance-attributes
    """Authenticated server-owned run record nested under a Session."""

    run_id: str
    session_id: str
    objective: str
    status: RunStatus
    started_at: datetime
    completed_at: datetime | None = None
    summary: str | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)
    meta: ResponseMeta | None = None

    @classmethod
    def from_response(cls, body: Any, *, meta: ResponseMeta) -> "Run":
        data = as_mapping(body, field="run")
        required = ("run_id", "session_id", "objective")
        for field_name in required:
            if not isinstance(data.get(field_name), str) or not data[field_name]:
                raise VoscusValidationError(f"{field_name} must be a non-empty string")
        metadata = data.get("metadata", {})
        summary = data.get("summary")
        if not isinstance(metadata, Mapping):
            raise VoscusValidationError("metadata must be an object")
        if summary is not None and not isinstance(summary, str):
            raise VoscusValidationError("summary must be a string or null")
        started = parse_datetime(data.get("started_at"), field="started_at", allow_none=False)
        assert started is not None
        return cls(
            run_id=data["run_id"], session_id=data["session_id"],
            objective=data["objective"],
            status=parse_enum(RunStatus, data.get("status"), field="status"),
            started_at=started,
            completed_at=parse_datetime(data.get("completed_at"), field="completed_at"),
            summary=summary, metadata=dict(metadata), meta=meta,
        )

    @property
    def is_terminal(self) -> bool:
        return self.status in TERMINAL_RUN_STATUSES
