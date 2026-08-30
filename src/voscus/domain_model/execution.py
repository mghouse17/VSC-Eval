"""Canonical Execution — the record of an actual attempt to carry out an
Action after Voscus authorized it.

Execution NEVER implies success. Its lifecycle is a strict, auditable state
machine (PENDING → AUTHORIZED → EXECUTING → terminal, with TIMED_OUT/UNKNOWN
reconciliation states); the allowed transitions live in
voscus.domain_model.execution_transitions and are enforced exclusively by
voscus.db.execution_service.ExecutionService. This dataclass validates a single
record's shape and per-state timestamp invariants; it does not itself perform
transitions. See docs/execution-state-machine.md.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from types import MappingProxyType
from typing import Any, Mapping

from voscus.domain_model.common import (
    format_utc,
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
    validate_request_id,
)
from voscus.domain_model.enums import TERMINAL_EXECUTION_STATUSES, ExecutionStatus
from voscus.engine.serialization import JsonSerializable

__all__ = [
    "ExecutionValidationError",
    "Execution",
    "SERVER_OWNED_EXECUTION_FIELDS",
    "reject_server_owned_execution_fields",
]


class ExecutionValidationError(DomainModelError):
    """Raised when a canonical Execution record fails field-level validation.

    Distinct from ExecutionAuthorizationError and ExecutionTransitionError
    (voscus.domain_model.common), which concern the authorization chain and the
    transition matrix respectively.
    """


_EXECUTION_FIELDS = frozenset(
    {
        "execution_id", "schema_version", "action_id", "decision_id", "approval_id",
        "project_id", "session_id", "run_id", "status", "executor_type", "executor_id",
        "request_id", "request_fingerprint", "idempotency_key", "retry_of_execution_id",
        "attempt_number", "started_at", "authorized_at", "completed_at", "timed_out_at",
        "unknown_at", "cancelled_at", "last_reconciliation_attempt_at", "result_summary",
        "result_reference", "failure_code", "failure_summary", "cancellation_reason",
        "observed_effects", "metadata", "created_at",
    }
)

# Fields the server owns exclusively: a caller creating an Execution through any
# untyped request boundary (e.g. a future API request dict) must NOT supply
# these. request_fingerprint in particular is computed only by ExecutionService
# and is never a caller input — an unexpected value is rejected, not ignored.
SERVER_OWNED_EXECUTION_FIELDS = frozenset(
    {
        "execution_id", "schema_version", "status", "request_fingerprint", "attempt_number",
        "authorized_at", "started_at", "completed_at", "timed_out_at", "unknown_at",
        "cancelled_at", "last_reconciliation_attempt_at", "created_at",
    }
)


def reject_server_owned_execution_fields(
    data: Mapping[str, Any], error_type: type[DomainModelError] = ExecutionValidationError
) -> None:
    """Raise if an untyped create-request payload contains any server-owned field.

    This is the ingress guard the future HTTP API / SDK use so that a caller can
    never supply request_fingerprint, status, lifecycle timestamps, etc. Present
    server-owned fields are rejected as unsupported input — never silently
    ignored.
    """
    present = sorted(SERVER_OWNED_EXECUTION_FIELDS.intersection(data))
    if present:
        raise error_type(
            f"execution create request must not contain server-owned field(s): "
            f"{', '.join(present)}"
        )


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class Execution(JsonSerializable):
    """One immutable attempt to carry out an authorized Action.

    A retry is always a NEW Execution (new execution_id, retry_of_execution_id
    set); a record is never reset back to a non-terminal status. Per-state
    invariants below govern only the LIFECYCLE TIMESTAMPS — non-timestamp fields
    (request_id, request_fingerprint, action_id, executor_*, idempotency_key,
    attempt_number, metadata) are populated at PENDING as normal.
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
    executor_type: str
    executor_id: str
    request_id: str
    request_fingerprint: str
    idempotency_key: str | None = None
    retry_of_execution_id: str | None = None
    attempt_number: int = 1
    # Lifecycle timestamps (governed by the per-state invariants below).
    started_at: datetime | None = None
    authorized_at: datetime | None = None
    completed_at: datetime | None = None
    timed_out_at: datetime | None = None
    unknown_at: datetime | None = None
    cancelled_at: datetime | None = None
    last_reconciliation_attempt_at: datetime | None = None
    # Outcome / cancellation detail.
    result_summary: str | None = None
    result_reference: str | None = None
    failure_code: str | None = None
    failure_summary: str | None = None
    cancellation_reason: str | None = None
    observed_effects: Mapping[str, Any] | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=utc_now)

    def __post_init__(self) -> None:  # pylint: disable=too-many-branches,too-many-statements
        err = ExecutionValidationError
        object.__setattr__(
            self, "execution_id", validate_id("Execution.execution_id", self.execution_id, err)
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
            self, "executor_type",
            validate_non_empty_string("Execution.executor_type", self.executor_type, err),
        )
        object.__setattr__(
            self, "executor_id",
            validate_non_empty_string("Execution.executor_id", self.executor_id, err),
        )
        object.__setattr__(self, "request_id", validate_request_id(self.request_id, err))
        object.__setattr__(
            self, "request_fingerprint",
            validate_non_empty_string(
                "Execution.request_fingerprint", self.request_fingerprint, err
            ),
        )
        object.__setattr__(
            self, "retry_of_execution_id",
            validate_optional_id(
                "Execution.retry_of_execution_id", self.retry_of_execution_id, err
            ),
        )
        if (
            self.retry_of_execution_id is not None
            and self.retry_of_execution_id == self.execution_id
        ):
            raise err("Execution.retry_of_execution_id must not reference itself")
        if isinstance(self.attempt_number, bool) or not isinstance(self.attempt_number, int):
            raise err("Execution.attempt_number must be an int")
        if self.attempt_number < 1:
            raise err("Execution.attempt_number must be >= 1")
        # Parse every lifecycle timestamp (optional except created_at).
        for ts_name in (
            "started_at", "authorized_at", "completed_at", "timed_out_at",
            "unknown_at", "cancelled_at", "last_reconciliation_attempt_at",
        ):
            object.__setattr__(
                self, ts_name,
                parse_timestamp(
                    getattr(self, ts_name), name=f"Execution.{ts_name}",
                    error_type=err, allow_none=True,
                ),
            )
        object.__setattr__(
            self, "created_at",
            parse_timestamp(self.created_at, name="Execution.created_at", error_type=err),
        )
        self._validate_lifecycle_timestamps(err)
        self._validate_outcome_fields(err)
        object.__setattr__(
            self, "cancellation_reason",
            validate_optional_string(
                "Execution.cancellation_reason", self.cancellation_reason, err
            ),
        )
        object.__setattr__(
            self, "idempotency_key",
            validate_optional_string("Execution.idempotency_key", self.idempotency_key, err),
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
            "Execution.metadata", self.metadata, max_bytes=MAX_METADATA_BYTES, error_type=err
        )
        object.__setattr__(self, "metadata", MappingProxyType(metadata))

    def _validate_lifecycle_timestamps(self, err: type[ExecutionValidationError]) -> None:
        """Enforce which lifecycle timestamps must (and must not) be set per state."""
        status = self.status
        is_terminal = status in TERMINAL_EXECUTION_STATUSES

        # completed_at: exactly the terminal states.
        if is_terminal and self.completed_at is None:
            raise err(f"Execution.status {status.value!r} requires completed_at")
        if not is_terminal and self.completed_at is not None:
            raise err(f"Execution.completed_at must be None while status is {status.value!r}")

        # authorized_at: required at AUTHORIZED; forbidden at PENDING.
        if status == ExecutionStatus.AUTHORIZED and self.authorized_at is None:
            raise err("Execution.status 'authorized' requires authorized_at")
        if status == ExecutionStatus.PENDING and self.authorized_at is not None:
            raise err("Execution.authorized_at must be None while status is 'pending'")

        # started_at: required at EXECUTING; forbidden before execution begins.
        if status == ExecutionStatus.EXECUTING and self.started_at is None:
            raise err("Execution.status 'executing' requires started_at")
        if status in (ExecutionStatus.PENDING, ExecutionStatus.AUTHORIZED) and (
            self.started_at is not None
        ):
            raise err(f"Execution.started_at must be None while status is {status.value!r}")

        # timed_out_at: required at TIMED_OUT; only ever set on timeout-reachable states.
        if status == ExecutionStatus.TIMED_OUT and self.timed_out_at is None:
            raise err("Execution.status 'timed_out' requires timed_out_at")
        _forbid_unless(
            self, "timed_out_at", err,
            {ExecutionStatus.TIMED_OUT, ExecutionStatus.UNKNOWN,
             ExecutionStatus.SUCCEEDED, ExecutionStatus.FAILED},
        )

        # unknown_at: required at UNKNOWN; only set on unknown-reachable states.
        if status == ExecutionStatus.UNKNOWN and self.unknown_at is None:
            raise err("Execution.status 'unknown' requires unknown_at")
        _forbid_unless(
            self, "unknown_at", err,
            {ExecutionStatus.UNKNOWN, ExecutionStatus.SUCCEEDED, ExecutionStatus.FAILED},
        )

        # last_reconciliation_attempt_at: only set on reconciliation-reachable states.
        _forbid_unless(
            self, "last_reconciliation_attempt_at", err,
            {ExecutionStatus.UNKNOWN, ExecutionStatus.SUCCEEDED, ExecutionStatus.FAILED},
        )

        # cancelled_at: required at CANCELLED; forbidden otherwise.
        if status == ExecutionStatus.CANCELLED and self.cancelled_at is None:
            raise err("Execution.status 'cancelled' requires cancelled_at")
        _forbid_unless(self, "cancelled_at", err, {ExecutionStatus.CANCELLED})

    def _validate_outcome_fields(self, err: type[ExecutionValidationError]) -> None:
        """Enforce failure/cancellation-detail fields against the status."""
        for opt_name in ("result_summary", "result_reference", "failure_code", "failure_summary"):
            object.__setattr__(
                self, opt_name,
                validate_optional_string(f"Execution.{opt_name}", getattr(self, opt_name), err),
            )
        has_failure_info = bool(self.failure_code or self.failure_summary)
        if self.status == ExecutionStatus.FAILED and not has_failure_info:
            raise err("Execution.status 'failed' requires failure_code or failure_summary")
        if self.status != ExecutionStatus.FAILED and has_failure_info:
            raise err(
                f"Execution.failure_code/failure_summary must be unset while status is "
                f"{self.status.value!r}"
            )
        # cancellation_reason: required at CANCELLED, forbidden otherwise.
        cancel_reason = (self.cancellation_reason or "").strip()
        if self.status == ExecutionStatus.CANCELLED and not cancel_reason:
            raise err("Execution.status 'cancelled' requires cancellation_reason")
        if self.status != ExecutionStatus.CANCELLED and self.cancellation_reason is not None:
            raise err(
                f"Execution.cancellation_reason must be None while status is {self.status.value!r}"
            )

    def to_dict(self) -> dict[str, Any]:
        def _iso(value: datetime | None) -> str | None:
            # format_utc, not isoformat: an aware non-UTC value would otherwise
            # be serialized on its own offset, and this dict feeds both the API
            # response and the persisted row. Identical output for the UTC values
            # every server writer produces; correct for anything else.
            return format_utc(value)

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
            "executor_type": self.executor_type,
            "executor_id": self.executor_id,
            "request_id": self.request_id,
            "request_fingerprint": self.request_fingerprint,
            "idempotency_key": self.idempotency_key,
            "retry_of_execution_id": self.retry_of_execution_id,
            "attempt_number": self.attempt_number,
            "started_at": _iso(self.started_at),
            "authorized_at": _iso(self.authorized_at),
            "completed_at": _iso(self.completed_at),
            "timed_out_at": _iso(self.timed_out_at),
            "unknown_at": _iso(self.unknown_at),
            "cancelled_at": _iso(self.cancelled_at),
            "last_reconciliation_attempt_at": _iso(self.last_reconciliation_attempt_at),
            "result_summary": self.result_summary,
            "result_reference": self.result_reference,
            "failure_code": self.failure_code,
            "failure_summary": self.failure_summary,
            "cancellation_reason": self.cancellation_reason,
            "observed_effects": (
                dict(self.observed_effects) if self.observed_effects is not None else None
            ),
            "metadata": dict(self.metadata),
            "created_at": format_utc(self.created_at),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Execution:
        """Reconstruct an Execution from a full record dict (trusted DB-load path).

        This is NOT the caller-facing create-request boundary; it accepts every
        persisted field, including server-owned ones like request_fingerprint.
        The untrusted create-request guard is reject_server_owned_execution_fields.
        """
        if not isinstance(data, dict):
            raise ExecutionValidationError("Execution data must be a dictionary")
        unknown = sorted(set(data) - _EXECUTION_FIELDS)
        if unknown:
            raise ExecutionValidationError(f"Unknown Execution field(s): {', '.join(unknown)}")
        required = ("action_id", "decision_id", "executor_type", "executor_id",
                    "request_id", "request_fingerprint")
        missing = [k for k in required if k not in data]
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
            "executor_type": data["executor_type"],
            "executor_id": data["executor_id"],
            "request_id": data["request_id"],
            "request_fingerprint": data["request_fingerprint"],
            "status": status,
        }
        for opt in (
            "execution_id", "schema_version", "approval_id", "project_id", "session_id",
            "run_id", "idempotency_key", "retry_of_execution_id", "attempt_number",
            "started_at", "authorized_at", "completed_at", "timed_out_at", "unknown_at",
            "cancelled_at", "last_reconciliation_attempt_at", "result_summary",
            "result_reference", "failure_code", "failure_summary", "cancellation_reason",
            "observed_effects", "metadata", "created_at",
        ):
            if opt in data:
                kwargs[opt] = data[opt]
        return cls(**kwargs)


def _forbid_unless(
    execution: Execution,
    ts_name: str,
    err: type[ExecutionValidationError],
    allowed_statuses: set[ExecutionStatus],
) -> None:
    """Raise if a lifecycle timestamp is set while status is not in allowed_statuses."""
    if getattr(execution, ts_name) is not None and execution.status not in allowed_statuses:
        raise err(
            f"Execution.{ts_name} must be None while status is {execution.status.value!r}"
        )
