"""Typed models and request payloads for Execution records.

Mirrors the server's canonical Execution shape and eight-valued status
vocabulary. The executions HTTP routes are live (create/get/transitions); these
models parse the server's responses and build the request payloads the routes
accept. Execution state is never computed locally; the SDK only serializes intent
and parses server results.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Mapping

from voscus_sdk.exceptions import VoscusValidationError
from voscus_sdk.models.common import ResponseMeta, as_mapping, parse_datetime, parse_enum

__all__ = [
    "ExecutionStatus",
    "REPORTABLE_EXECUTION_STATUSES",
    "Execution",
    "ExecutionLease",
    "ExecutionCreateRequest",
    "ExecutionResultRequest",
]


class ExecutionStatus(str, Enum):
    """Lifecycle status of an Execution attempt (mirrors the server vocabulary).

    Unknown status strings are rejected on parse — the SDK never invents an
    execution state it does not recognize.
    """

    PENDING = "pending"
    AUTHORIZED = "authorized"
    EXECUTING = "executing"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed_out"
    UNKNOWN = "unknown"


# Statuses that report_execution_result may report as a final outcome from EXECUTING.
# SUCCEEDED/FAILED/CANCELLED are terminal; TIMED_OUT/UNKNOWN are unresolved outcomes
# a caller may report (the server later reconciles them). Any other ExecutionStatus
# (PENDING/AUTHORIZED/EXECUTING) is not a reportable result.
REPORTABLE_EXECUTION_STATUSES: frozenset["ExecutionStatus"] = frozenset(
    {
        ExecutionStatus.SUCCEEDED,
        ExecutionStatus.FAILED,
        ExecutionStatus.CANCELLED,
        ExecutionStatus.TIMED_OUT,
        ExecutionStatus.UNKNOWN,
    }
)


@dataclass(frozen=True, slots=True)
class ExecutionLease:
    """Server-issued remote-worker ownership reference."""

    execution_id: str
    lease_owner: str
    fencing_token: int
    lease_expires_at: datetime
    execution_deadline_at: datetime
    meta: ResponseMeta

    @classmethod
    def from_response(cls, body: Any, *, meta: ResponseMeta) -> "ExecutionLease":
        data = as_mapping(body, field="execution lease")
        execution_id = data.get("execution_id")
        lease_owner = data.get("lease_owner")
        fencing_token = data.get("fencing_token")
        if not isinstance(execution_id, str) or not execution_id:
            raise VoscusValidationError("execution_id must be a non-empty string")
        if not isinstance(lease_owner, str) or not lease_owner:
            raise VoscusValidationError("lease_owner must be a non-empty string")
        if (isinstance(fencing_token, bool) or not isinstance(fencing_token, int)
                or fencing_token < 1):
            raise VoscusValidationError("fencing_token must be a positive integer")
        expires = parse_datetime(data.get("lease_expires_at"), field="lease_expires_at")
        deadline = parse_datetime(
            data.get("execution_deadline_at"), field="execution_deadline_at"
        )
        if expires is None or deadline is None:
            raise VoscusValidationError("execution lease timestamps are required")
        return cls(
            execution_id=execution_id, lease_owner=lease_owner,
            fencing_token=fencing_token, lease_expires_at=expires,
            execution_deadline_at=deadline, meta=meta,
        )

    def to_reference(self) -> dict[str, Any]:
        """Serialize only the opaque ownership fields accepted by mutations."""
        return {
            "lease_owner": self.lease_owner,
            "fencing_token": self.fencing_token,
        }


@dataclass(frozen=True, slots=True)
class Execution:  # pylint: disable=too-many-instance-attributes
    """A parsed Execution record. Unknown fields are preserved in ``meta.raw``."""

    execution_id: str
    action_id: str | None
    decision_id: str | None
    approval_id: str | None
    project_id: str | None
    status: ExecutionStatus
    executor_type: str | None
    executor_id: str | None
    attempt_number: int | None
    retry_of_execution_id: str | None
    result_summary: str | None
    failure_code: str | None
    failure_summary: str | None
    created_at: datetime | None
    authorized_at: datetime | None
    started_at: datetime | None
    completed_at: datetime | None
    metadata: Mapping[str, Any]
    meta: ResponseMeta
    lease: ExecutionLease | None = None

    @classmethod
    def from_response(cls, body: Any, *, meta: ResponseMeta) -> "Execution":
        data = as_mapping(body, field="execution")
        status = parse_enum(ExecutionStatus, data.get("status"), field="status")
        assert status is not None
        execution_id = data.get("execution_id")
        if not isinstance(execution_id, str) or not execution_id:
            raise VoscusValidationError("execution_id must be a non-empty string")
        metadata = data.get("metadata")
        return cls(
            execution_id=execution_id,
            action_id=data.get("action_id"),
            decision_id=data.get("decision_id"),
            approval_id=data.get("approval_id"),
            project_id=data.get("project_id"),
            status=status,
            executor_type=data.get("executor_type"),
            executor_id=data.get("executor_id"),
            attempt_number=data.get("attempt_number"),
            retry_of_execution_id=data.get("retry_of_execution_id"),
            result_summary=data.get("result_summary"),
            failure_code=data.get("failure_code"),
            failure_summary=data.get("failure_summary"),
            created_at=parse_datetime(data.get("created_at"), field="created_at"),
            authorized_at=parse_datetime(data.get("authorized_at"), field="authorized_at"),
            started_at=parse_datetime(data.get("started_at"), field="started_at"),
            completed_at=parse_datetime(data.get("completed_at"), field="completed_at"),
            metadata=dict(metadata) if isinstance(metadata, Mapping) else {},
            meta=meta,
        )


@dataclass(frozen=True, slots=True)
class ExecutionCreateRequest:
    """Client-side payload to create a new Execution for an action.

    The server computes the request fingerprint and owns all state — the SDK
    only sends the executor binding and optional linkage.
    """

    executor_type: str
    executor_id: str
    decision_id: str | None = None
    approval_id: str | None = None
    project_id: str | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def to_payload(self) -> dict[str, Any]:
        if not self.executor_type or not self.executor_id:
            raise VoscusValidationError("executor_type and executor_id are required")
        payload: dict[str, Any] = {
            "executor_type": self.executor_type,
            "executor_id": self.executor_id,
        }
        if self.decision_id is not None:
            payload["decision_id"] = self.decision_id
        if self.approval_id is not None:
            payload["approval_id"] = self.approval_id
        if self.project_id is not None:
            payload["project_id"] = self.project_id
        if self.metadata:
            payload["metadata"] = dict(self.metadata)
        return payload


@dataclass(frozen=True, slots=True)
class ExecutionResultRequest:
    """Client-side payload reporting a terminal execution outcome.

    ``succeeded`` selects success vs. failure; failure details are ignored on a
    success report and vice versa. The server validates the transition.
    """

    succeeded: bool
    result_summary: str | None = None
    result_reference: str | None = None
    failure_code: str | None = None
    failure_summary: str | None = None
    observed_effects: Mapping[str, Any] | None = None
    metadata: Mapping[str, Any] | None = None

    def to_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"succeeded": self.succeeded}
        if self.succeeded:
            if self.result_summary is not None:
                payload["result_summary"] = self.result_summary
            if self.result_reference is not None:
                payload["result_reference"] = self.result_reference
        else:
            if self.failure_code is not None:
                payload["failure_code"] = self.failure_code
            if self.failure_summary is not None:
                payload["failure_summary"] = self.failure_summary
        if self.observed_effects is not None:
            payload["observed_effects"] = dict(self.observed_effects)
        if self.metadata is not None:
            payload["metadata"] = dict(self.metadata)
        return payload
