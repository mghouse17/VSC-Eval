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
    # Optional, because a reserved PENDING Run has never started. The server has
    # always been able to return null here; this model used to reject it, so a
    # historical Run was unreadable through the SDK entirely.
    started_at: datetime | None = None
    completed_at: datetime | None = None
        # Derived server-side from committed Voscus records -- never sent by
        # the caller and never computed here. Optional with a None default so a
        # response from a server predating the field still parses.
    last_activity_at: datetime | None = None
    summary: str | None = None
    # Explicit failure evidence, populated by the server only for FAILED. Both
    # default to None so a response from an older server -- which omits them
    # entirely -- still parses. `failure_code` identifies the SOURCE of the
    # failure report, not a causal category, and must not be branched on as an
    # error taxonomy. A CANCELLED Run carries its reason in `summary`.
    failure_code: str | None = None
    failure_summary: str | None = None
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
        # Tolerant by design: absent means "this server predates the field", not
        # "null". Only a present, non-null value is shape-checked, so the SDK
        # keeps working against both servers without a version negotiation.
        failure = {}
        for name in ("failure_code", "failure_summary"):
            value = data.get(name)
            if value is not None and not isinstance(value, str):
                raise VoscusValidationError(f"{name} must be a string or null")
            failure[name] = value
        return cls(
            run_id=data["run_id"], session_id=data["session_id"],
            objective=data["objective"],
            status=parse_enum(RunStatus, data.get("status"), field="status"),
            started_at=parse_datetime(data.get("started_at"), field="started_at"),
            completed_at=parse_datetime(data.get("completed_at"), field="completed_at"),
            last_activity_at=parse_datetime(
                data.get("last_activity_at"), field="last_activity_at",
            ),
            summary=summary, failure_code=failure["failure_code"],
            failure_summary=failure["failure_summary"],
            metadata=dict(metadata), meta=meta,
        )

    @property
    def is_terminal(self) -> bool:
        return self.status in TERMINAL_RUN_STATUSES

    @property
    def duration_seconds(self) -> float | None:
        """Elapsed wall-clock seconds, or ``None`` if either endpoint is missing.

        Computed from the parsed timestamps rather than read from the response,
        so the SDK cannot drift from the server: both derive the same value from
        the same two fields, and there is no stored third copy to go stale. The
        name matches the server's ``duration_seconds`` deliberately -- one value,
        one name, on both sides of the wire.
        """
        if self.started_at is None or self.completed_at is None:
            return None
        return (self.completed_at - self.started_at).total_seconds()
