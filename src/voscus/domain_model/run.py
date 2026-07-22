"""Canonical Run — one bounded agent attempt, workflow invocation, or job
within a Session. A Run contains one or more Actions.

See docs/domain-model.md "Run Lifecycle" for the full state-transition table
and the retry-creates-a-new-run policy (parent_run_id / retry_of_run_id).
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
from voscus.domain_model.enums import TERMINAL_RUN_STATUSES, RunStatus
from voscus.engine.serialization import JsonSerializable

__all__ = ["RunValidationError", "Run"]


class RunValidationError(DomainModelError):
    """Raised when a Run fails validation."""


_RUN_FIELDS = frozenset(
    {
        "run_id", "schema_version", "project_id", "session_id", "external_run_id",
        "run_type", "status", "initiated_by", "started_at", "completed_at",
        "failure_code", "failure_summary", "parent_run_id", "retry_of_run_id",
        "sequence_number", "metadata", "created_at", "updated_at",
    }
)


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class Run(JsonSerializable):
    """One bounded execution attempt (agent run, workflow invocation, job)."""

    run_id: str = field(default_factory=new_id)
    schema_version: str = CURRENT_SCHEMA_VERSION
    project_id: str
    session_id: str
    external_run_id: str | None = None
    run_type: str
    status: RunStatus = RunStatus.PENDING
    initiated_by: str
    started_at: datetime | None = None
    completed_at: datetime | None = None
    failure_code: str | None = None
    failure_summary: str | None = None
    parent_run_id: str | None = None
    retry_of_run_id: str | None = None
    sequence_number: int | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=utc_now)
    updated_at: datetime = field(default_factory=utc_now)

    def __post_init__(self) -> None:  # pylint: disable=too-many-branches
        err = RunValidationError
        object.__setattr__(self, "run_id", validate_id("Run.run_id", self.run_id, err))
        if self.schema_version != CURRENT_SCHEMA_VERSION:
            raise err(
                f"Run.schema_version must be {CURRENT_SCHEMA_VERSION!r}, "
                f"got {self.schema_version!r}"
            )
        object.__setattr__(self, "project_id", validate_id("Run.project_id", self.project_id, err))
        object.__setattr__(self, "session_id", validate_id("Run.session_id", self.session_id, err))
        object.__setattr__(
            self, "external_run_id",
            validate_optional_string("Run.external_run_id", self.external_run_id, err),
        )
        object.__setattr__(
            self, "run_type", validate_non_empty_string("Run.run_type", self.run_type, err)
        )
        object.__setattr__(
            self, "status", coerce_enum(RunStatus, self.status, name="Run.status", error_type=err)
        )
        object.__setattr__(
            self, "initiated_by",
            validate_non_empty_string("Run.initiated_by", self.initiated_by, err),
        )
        object.__setattr__(
            self, "started_at",
            parse_timestamp(
                self.started_at, name="Run.started_at", error_type=err, allow_none=True
            ),
        )
        object.__setattr__(
            self, "completed_at",
            parse_timestamp(
                self.completed_at, name="Run.completed_at", error_type=err, allow_none=True
            ),
        )
        validate_timestamp_order(
            earlier_name="started_at", earlier=self.started_at,
            later_name="completed_at", later=self.completed_at,
            error_type=err,
        )
        if self.status in TERMINAL_RUN_STATUSES and self.completed_at is None:
            raise err(f"Run.status {self.status.value!r} requires completed_at to be set")
        if self.status not in TERMINAL_RUN_STATUSES and self.completed_at is not None:
            raise err(f"Run.completed_at must not be set while status is {self.status.value!r}")
        if self.status == RunStatus.FAILED and not self.failure_code and not self.failure_summary:
            raise err("Run.status FAILED requires failure_code or failure_summary")
        if self.status != RunStatus.FAILED and (self.failure_code or self.failure_summary):
            raise err("Run.failure_code/failure_summary require status FAILED")
        object.__setattr__(
            self, "failure_code",
            validate_optional_string("Run.failure_code", self.failure_code, err),
        )
        object.__setattr__(
            self, "failure_summary",
            validate_optional_string("Run.failure_summary", self.failure_summary, err),
        )
        object.__setattr__(
            self, "parent_run_id",
            validate_optional_id("Run.parent_run_id", self.parent_run_id, err),
        )
        object.__setattr__(
            self, "retry_of_run_id",
            validate_optional_id("Run.retry_of_run_id", self.retry_of_run_id, err),
        )
        if self.retry_of_run_id is not None and self.retry_of_run_id == self.run_id:
            raise err("Run.retry_of_run_id must not reference itself")
        if self.parent_run_id is not None and self.parent_run_id == self.run_id:
            raise err("Run.parent_run_id must not reference itself")
        if self.sequence_number is not None:
            if isinstance(self.sequence_number, bool) or not isinstance(self.sequence_number, int):
                raise err("Run.sequence_number must be an int or None")
            if self.sequence_number < 0:
                raise err("Run.sequence_number must be >= 0")
        metadata = validate_json_mapping(
            "Run.metadata", self.metadata, max_bytes=MAX_METADATA_BYTES, error_type=err
        )
        object.__setattr__(self, "metadata", MappingProxyType(metadata))
        object.__setattr__(
            self, "created_at",
            parse_timestamp(self.created_at, name="Run.created_at", error_type=err),
        )
        object.__setattr__(
            self, "updated_at",
            parse_timestamp(self.updated_at, name="Run.updated_at", error_type=err),
        )
        validate_timestamp_order(
            earlier_name="created_at", earlier=self.created_at,
            later_name="updated_at", later=self.updated_at,
            error_type=err,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "schema_version": self.schema_version,
            "project_id": self.project_id,
            "session_id": self.session_id,
            "external_run_id": self.external_run_id,
            "run_type": self.run_type,
            "status": self.status.value,
            "initiated_by": self.initiated_by,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "failure_code": self.failure_code,
            "failure_summary": self.failure_summary,
            "parent_run_id": self.parent_run_id,
            "retry_of_run_id": self.retry_of_run_id,
            "sequence_number": self.sequence_number,
            "metadata": dict(self.metadata),
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Run:
        if not isinstance(data, dict):
            raise RunValidationError("Run data must be a dictionary")
        unknown = sorted(set(data) - _RUN_FIELDS)
        if unknown:
            raise RunValidationError(f"Unknown Run field(s): {', '.join(unknown)}")
        missing = [
            k for k in ("project_id", "session_id", "run_type", "initiated_by") if k not in data
        ]
        if missing:
            raise RunValidationError(
                f"Run data is missing required field(s): {', '.join(missing)}"
            )
        try:
            status = RunStatus(data.get("status", RunStatus.PENDING.value))
        except ValueError as exc:
            raise RunValidationError(str(exc)) from exc
        kwargs: dict[str, Any] = {
            "project_id": data["project_id"],
            "session_id": data["session_id"],
            "run_type": data["run_type"],
            "initiated_by": data["initiated_by"],
            "status": status,
        }
        for opt in (
            "run_id", "schema_version", "external_run_id", "started_at", "completed_at",
            "failure_code", "failure_summary", "parent_run_id", "retry_of_run_id",
            "sequence_number", "metadata", "created_at", "updated_at",
        ):
            if opt in data:
                kwargs[opt] = data[opt]
        return cls(**kwargs)
