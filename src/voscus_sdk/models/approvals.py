"""Typed models for Approval records.

The canonical Approval shape mirrors the server domain model (approval_id,
decision_id, action_id, status, reviewer, review_outcome, reason, timestamps).
There is **no live approvals HTTP route yet** — these models are parsed from
mocked responses today and become live when the server route lands
("requires a future server route"; see the SDK support matrix in the README).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Any, Mapping

from voscus_sdk.exceptions import VoscusValidationError
from voscus_sdk.models.common import ResponseMeta, as_mapping, parse_datetime, parse_enum

__all__ = ["ApprovalStatus", "Approval"]


class ApprovalStatus(str, Enum):
    """Lifecycle status of an Approval (mirrors the server vocabulary)."""

    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    CANCELLED = "cancelled"


@dataclass(frozen=True, slots=True)
class Approval:  # pylint: disable=too-many-instance-attributes
    """A parsed Approval record. Unknown fields are preserved in ``meta.raw``."""

    approval_id: str
    decision_id: str | None
    action_id: str | None
    project_id: str | None
    status: ApprovalStatus
    reviewer: str | None
    review_outcome: str | None
    reason: str | None
    conditions: Mapping[str, Any] | None
    requested_at: datetime | None
    responded_at: datetime | None
    expires_at: datetime | None
    remaining_seconds: int | None
    expired: bool
    metadata: Mapping[str, Any]
    meta: ResponseMeta

    @classmethod
    def from_response(cls, body: Any, *, meta: ResponseMeta) -> "Approval":
        data = as_mapping(body, field="approval")
        status = parse_enum(ApprovalStatus, data.get("status"), field="status")
        assert status is not None
        conditions = data.get("conditions")
        metadata = data.get("metadata")
        approval_id = data.get("approval_id")
        if not isinstance(approval_id, str) or not approval_id:
            raise VoscusValidationError("approval_id must be a non-empty string")
        # Server-computed expiration (present on list items + the detail payload). The
        # canonical envelope carries `expires_at`; `remaining_seconds`/`expired` live in
        # an `expiration` sub-block. Both are optional for backward compatibility.
        expiration = data.get("expiration")
        expiration = expiration if isinstance(expiration, Mapping) else {}
        remaining = expiration.get("remaining_seconds")
        return cls(
            approval_id=approval_id,
            decision_id=data.get("decision_id"),
            action_id=data.get("action_id"),
            project_id=data.get("project_id"),
            status=status,
            reviewer=data.get("reviewer"),
            review_outcome=data.get("review_outcome"),
            reason=data.get("reason"),
            conditions=dict(conditions) if isinstance(conditions, Mapping) else None,
            requested_at=parse_datetime(data.get("requested_at"), field="requested_at"),
            responded_at=parse_datetime(data.get("responded_at"), field="responded_at"),
            expires_at=parse_datetime(data.get("expires_at"), field="expires_at"),
            remaining_seconds=remaining if isinstance(remaining, int) else None,
            expired=bool(expiration.get("expired", False)),
            metadata=dict(metadata) if isinstance(metadata, Mapping) else {},
            meta=meta,
        )
