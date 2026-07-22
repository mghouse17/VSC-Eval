"""Canonical Approval — a human (or authorized system) response to an
ESCALATE Decision.

Persistence note: Approval maps 1:1 onto Phase 0's existing ``escalations``
table — ``Approval.approval_id`` IS ``escalations.escalation_id`` (the
service layer already treats them as the same identifier; see
``DatabaseService.resolve_approval``). This package does not rename the
table or introduce a parallel one; see docs/domain-model.md "Approval:
Persistence Mapping" and migrations/007_approval_envelope.sql.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from types import MappingProxyType
from typing import Any, Mapping

from voscus.domain_model.common import (
    CURRENT_SCHEMA_VERSION,
    MAX_METADATA_BYTES,
    DomainModelError,
    coerce_enum,
    new_id,
    parse_timestamp,
    utc_now,
    validate_id,
    validate_json_mapping,
    validate_optional_id,
    validate_optional_string,
    validate_timestamp_order,
)
from voscus.domain_model.enums import TERMINAL_APPROVAL_STATUSES, ApprovalStatus
from voscus.engine.serialization import JsonSerializable

__all__ = ["ApprovalRecordValidationError", "Approval"]


class ApprovalRecordValidationError(DomainModelError):
    """Raised when a canonical Approval fails validation.

    Named ApprovalRecordValidationError (not ApprovalValidationError) to
    avoid colliding with the existing, unrelated
    voscus.db.errors.ApprovalValidationError (CLI/service-layer input
    validation for approve/reject commands) — the two are deliberately kept
    as separate exception hierarchies for separate layers.
    """


_APPROVAL_FIELDS = frozenset(
    {
        "approval_id", "schema_version", "decision_id", "action_id", "project_id",
        "status", "reviewer", "review_outcome", "reason", "conditions",
        "requested_at", "responded_at", "expires_at", "metadata",
    }
)

_RESPONSE_STATUSES = frozenset({ApprovalStatus.APPROVED, ApprovalStatus.REJECTED})


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class Approval(JsonSerializable):
    """A single reviewer's response to one ESCALATE Decision.

    Phase 1 keeps the single-reviewer model already implemented in Phase 0
    (at most one Approval row is created per Decision by application logic).
    The schema does not forbid multiple Approval rows referencing the same
    Decision, so a future quorum/multi-reviewer workflow can be added without
    a breaking schema change — see docs/domain-model.md "Approval
    Cardinality".
    """

    approval_id: str = field(default_factory=new_id)
    schema_version: str = CURRENT_SCHEMA_VERSION
    decision_id: str
    action_id: str
    project_id: str | None = None
    status: ApprovalStatus = ApprovalStatus.PENDING
    reviewer: str | None = None
    review_outcome: str | None = None
    reason: str | None = None
    conditions: Mapping[str, Any] | None = None
    requested_at: datetime = field(default_factory=utc_now)
    responded_at: datetime | None = None
    expires_at: datetime | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:  # pylint: disable=too-many-branches
        err = ApprovalRecordValidationError
        object.__setattr__(
            self, "approval_id", validate_id("Approval.approval_id", self.approval_id, err)
        )
        if self.schema_version != CURRENT_SCHEMA_VERSION:
            raise err(
                f"Approval.schema_version must be {CURRENT_SCHEMA_VERSION!r}, "
                f"got {self.schema_version!r}"
            )
        object.__setattr__(
            self, "decision_id", validate_id("Approval.decision_id", self.decision_id, err)
        )
        object.__setattr__(
            self, "action_id", validate_id("Approval.action_id", self.action_id, err)
        )
        object.__setattr__(
            self, "project_id",
            validate_optional_id("Approval.project_id", self.project_id, err),
        )
        object.__setattr__(
            self, "status",
            coerce_enum(ApprovalStatus, self.status, name="Approval.status", error_type=err),
        )
        object.__setattr__(
            self, "reviewer",
            validate_optional_string("Approval.reviewer", self.reviewer, err),
        )
        object.__setattr__(
            self, "review_outcome",
            validate_optional_string("Approval.review_outcome", self.review_outcome, err),
        )
        if self.status in _RESPONSE_STATUSES:
            if self.review_outcome != self.status.value:
                raise err(
                    f"Approval.review_outcome must equal status ({self.status.value!r}) "
                    f"when status is APPROVED or REJECTED, got {self.review_outcome!r}"
                )
        elif self.review_outcome is not None:
            raise err(f"Approval.review_outcome must be None when status is {self.status.value!r}")
        object.__setattr__(
            self, "reason", validate_optional_string("Approval.reason", self.reason, err)
        )
        if self.conditions is not None:
            object.__setattr__(
                self, "conditions",
                MappingProxyType(
                    validate_json_mapping(
                        "Approval.conditions", self.conditions,
                        max_bytes=MAX_METADATA_BYTES, error_type=err,
                    )
                ),
            )
        object.__setattr__(
            self, "requested_at",
            parse_timestamp(self.requested_at, name="Approval.requested_at", error_type=err),
        )
        object.__setattr__(
            self, "responded_at",
            parse_timestamp(
                self.responded_at, name="Approval.responded_at",
                error_type=err, allow_none=True,
            ),
        )
        validate_timestamp_order(
            earlier_name="requested_at", earlier=self.requested_at,
            later_name="responded_at", later=self.responded_at,
            error_type=err,
        )
        if self.status in _RESPONSE_STATUSES and self.responded_at is None:
            raise err(f"Approval.responded_at is required when status is {self.status.value!r}")
        if self.status == ApprovalStatus.PENDING and self.responded_at is not None:
            raise err("Approval.responded_at must be None while status is PENDING")
        object.__setattr__(
            self, "expires_at",
            parse_timestamp(
                self.expires_at, name="Approval.expires_at",
                error_type=err, allow_none=True,
            ),
        )
        validate_timestamp_order(
            earlier_name="requested_at", earlier=self.requested_at,
            later_name="expires_at", later=self.expires_at,
            error_type=err,
        )
        metadata = validate_json_mapping(
            "Approval.metadata", self.metadata,
            max_bytes=MAX_METADATA_BYTES, error_type=err,
        )
        object.__setattr__(self, "metadata", MappingProxyType(metadata))

    @property
    def is_terminal(self) -> bool:
        return self.status in TERMINAL_APPROVAL_STATUSES

    def is_expired_as_of(self, now: datetime) -> bool:
        """True if this approval is effectively expired at `now`, regardless
        of its stored status — an approval whose expires_at has passed but
        whose status is still PENDING (no one has resolved it yet) is still
        expired for authorization purposes. See
        voscus.domain_model.relationships.authorize_execution.
        """
        return self.expires_at is not None and now > self.expires_at

    def to_dict(self) -> dict[str, Any]:
        return {
            "approval_id": self.approval_id,
            "schema_version": self.schema_version,
            "decision_id": self.decision_id,
            "action_id": self.action_id,
            "project_id": self.project_id,
            "status": self.status.value,
            "reviewer": self.reviewer,
            "review_outcome": self.review_outcome,
            "reason": self.reason,
            "conditions": dict(self.conditions) if self.conditions is not None else None,
            "requested_at": self.requested_at.isoformat(),
            "responded_at": self.responded_at.isoformat() if self.responded_at else None,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Approval:
        if not isinstance(data, dict):
            raise ApprovalRecordValidationError("Approval data must be a dictionary")
        unknown = sorted(set(data) - _APPROVAL_FIELDS)
        if unknown:
            raise ApprovalRecordValidationError(f"Unknown Approval field(s): {', '.join(unknown)}")
        missing = [k for k in ("decision_id", "action_id") if k not in data]
        if missing:
            raise ApprovalRecordValidationError(
                f"Approval data is missing required field(s): {', '.join(missing)}"
            )
        try:
            status = ApprovalStatus(data.get("status", ApprovalStatus.PENDING.value))
        except ValueError as exc:
            raise ApprovalRecordValidationError(str(exc)) from exc
        kwargs: dict[str, Any] = {
            "decision_id": data["decision_id"],
            "action_id": data["action_id"],
            "status": status,
        }
        for opt in (
            "approval_id", "schema_version", "project_id", "reviewer", "review_outcome",
            "reason", "conditions", "requested_at", "responded_at", "expires_at", "metadata",
        ):
            if opt in data:
                kwargs[opt] = data[opt]
        return cls(**kwargs)
