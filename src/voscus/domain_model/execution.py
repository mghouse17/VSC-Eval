"""Canonical Execution — the record of an actual attempt to carry out an
Action after Voscus permitted or authorized it.

Execution is a wholly new Phase 1 concept: Phase 0 only evaluates and
records decisions/escalations, it never attempts or records the outcome of
actually performing an action (see docs/domain-model.md "Execution").
Execution NEVER implies success — see ExecutionStatus in
voscus.domain_model.enums for the full outcome vocabulary, including
UNKNOWN for an unconfirmed connector response.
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
    validate_non_empty_string,
    validate_optional_id,
    validate_optional_string,
    validate_timestamp_order,
)
from voscus.domain_model.enums import TERMINAL_EXECUTION_STATUSES, ExecutionStatus
from voscus.engine.serialization import JsonSerializable

__all__ = ["ExecutionValidationError", "Execution"]


class ExecutionValidationError(DomainModelError):
    """Raised when a canonical Execution record fails field-level validation.

    Distinct from ExecutionAuthorizationError (voscus.domain_model.common),
    which is raised when a *well-formed* Execution is not authorized by its
    Decision/Approval chain — see voscus.domain_model.relationships.
    """


_EXECUTION_FIELDS = frozenset(
    {
        "execution_id", "schema_version", "action_id", "decision_id", "approval_id",
        "project_id", "session_id", "run_id", "status", "executor", "started_at",
        "completed_at", "result_summary", "result_reference", "failure_code",
        "failure_summary", "observed_effects", "idempotency_key", "metadata",
        "created_at",
    }
)


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class Execution(JsonSerializable):
    """One attempt to carry out an authorized/permitted Action.

    Reattempting execution creates a NEW Execution row referencing the same
    action_id/decision_id — this record is never mutated back to a
    non-terminal status once it reaches a terminal one. See
    docs/domain-model.md "Execution Lifecycle".
    """

    execution_id: str = field(default_factory=new_id)
    schema_version: str = CURRENT_SCHEMA_VERSION
    action_id: str
    decision_id: str
    approval_id: str | None = None
    project_id: str | None = None
    session_id: str | None = None
    run_id: str | None = None
    status: ExecutionStatus = ExecutionStatus.PENDING
    executor: str
    started_at: datetime | None = None
    completed_at: datetime | None = None
    result_summary: str | None = None
    result_reference: str | None = None
    failure_code: str | None = None
    failure_summary: str | None = None
    observed_effects: Mapping[str, Any] | None = None
    idempotency_key: str | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=utc_now)

    def __post_init__(self) -> None:  # pylint: disable=too-many-branches
        err = ExecutionValidationError
        object.__setattr__(
            self, "execution_id",
            validate_id("Execution.execution_id", self.execution_id, err),
        )
        if self.schema_version != CURRENT_SCHEMA_VERSION:
            raise err(
                f"Execution.schema_version must be {CURRENT_SCHEMA_VERSION!r}, "
                f"got {self.schema_version!r}"
            )
        object.__setattr__(
            self, "action_id", validate_id("Execution.action_id", self.action_id, err)
        )
        object.__setattr__(
            self, "decision_id", validate_id("Execution.decision_id", self.decision_id, err)
        )
        object.__setattr__(
            self, "approval_id",
            validate_optional_id("Execution.approval_id", self.approval_id, err),
        )
        object.__setattr__(
            self, "project_id",
            validate_optional_id("Execution.project_id", self.project_id, err),
        )
        object.__setattr__(
            self, "session_id",
            validate_optional_id("Execution.session_id", self.session_id, err),
        )
        object.__setattr__(
            self, "run_id", validate_optional_id("Execution.run_id", self.run_id, err)
        )
        object.__setattr__(
            self, "status",
            coerce_enum(ExecutionStatus, self.status, name="Execution.status", error_type=err),
        )
        object.__setattr__(
            self, "executor",
            validate_non_empty_string("Execution.executor", self.executor, err),
        )
        object.__setattr__(
            self, "started_at",
            parse_timestamp(
                self.started_at, name="Execution.started_at", error_type=err, allow_none=True
            ),
        )
        object.__setattr__(
            self, "completed_at",
            parse_timestamp(
                self.completed_at, name="Execution.completed_at",
                error_type=err, allow_none=True,
            ),
        )
        validate_timestamp_order(
            earlier_name="started_at", earlier=self.started_at,
            later_name="completed_at", later=self.completed_at,
            error_type=err,
        )
        if self.status in TERMINAL_EXECUTION_STATUSES and self.completed_at is None:
            raise err(f"Execution.status {self.status.value!r} requires completed_at to be set")
        if self.status not in TERMINAL_EXECUTION_STATUSES and self.completed_at is not None:
            raise err(
                f"Execution.completed_at must not be set while status is {self.status.value!r}"
            )
        has_failure_info = bool(self.failure_code or self.failure_summary)
        if self.status == ExecutionStatus.SUCCEEDED and has_failure_info:
            raise err("Execution.status SUCCEEDED must not carry a failure_code/failure_summary")
        if self.status == ExecutionStatus.FAILED and not has_failure_info:
            raise err("Execution.status FAILED requires failure_code or failure_summary")
        optional_string_fields = (
            "result_summary", "result_reference", "failure_code",
            "failure_summary", "idempotency_key",
        )
        for opt_name in optional_string_fields:
            object.__setattr__(
                self, opt_name,
                validate_optional_string(f"Execution.{opt_name}", getattr(self, opt_name), err),
            )
        if self.observed_effects is not None:
            object.__setattr__(
                self, "observed_effects",
                MappingProxyType(
                    validate_json_mapping(
                        "Execution.observed_effects", self.observed_effects,
                        max_bytes=MAX_METADATA_BYTES, error_type=err,
                    )
                ),
            )
        metadata = validate_json_mapping(
            "Execution.metadata", self.metadata,
            max_bytes=MAX_METADATA_BYTES, error_type=err,
        )
        object.__setattr__(self, "metadata", MappingProxyType(metadata))
        object.__setattr__(
            self, "created_at",
            parse_timestamp(self.created_at, name="Execution.created_at", error_type=err),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "execution_id": self.execution_id,
            "schema_version": self.schema_version,
            "action_id": self.action_id,
            "decision_id": self.decision_id,
            "approval_id": self.approval_id,
            "project_id": self.project_id,
            "session_id": self.session_id,
            "run_id": self.run_id,
            "status": self.status.value,
            "executor": self.executor,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "result_summary": self.result_summary,
            "result_reference": self.result_reference,
            "failure_code": self.failure_code,
            "failure_summary": self.failure_summary,
            "observed_effects": (
                dict(self.observed_effects) if self.observed_effects is not None else None
            ),
            "idempotency_key": self.idempotency_key,
            "metadata": dict(self.metadata),
            "created_at": self.created_at.isoformat(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Execution:
        if not isinstance(data, dict):
            raise ExecutionValidationError("Execution data must be a dictionary")
        unknown = sorted(set(data) - _EXECUTION_FIELDS)
        if unknown:
            raise ExecutionValidationError(f"Unknown Execution field(s): {', '.join(unknown)}")
        missing = [k for k in ("action_id", "decision_id", "executor") if k not in data]
        if missing:
            raise ExecutionValidationError(
                f"Execution data is missing required field(s): {', '.join(missing)}"
            )
        try:
            status = ExecutionStatus(data.get("status", ExecutionStatus.PENDING.value))
        except ValueError as exc:
            raise ExecutionValidationError(str(exc)) from exc
        kwargs: dict[str, Any] = {
            "action_id": data["action_id"],
            "decision_id": data["decision_id"],
            "executor": data["executor"],
            "status": status,
        }
        for opt in (
            "execution_id", "schema_version", "approval_id", "project_id", "session_id",
            "run_id", "started_at", "completed_at", "result_summary", "result_reference",
            "failure_code", "failure_summary", "observed_effects", "idempotency_key",
            "metadata", "created_at",
        ):
            if opt in data:
                kwargs[opt] = data[opt]
        return cls(**kwargs)
