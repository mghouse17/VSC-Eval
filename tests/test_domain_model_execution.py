"""Model validation tests for the canonical Execution (state-machine schema)."""

from __future__ import annotations

import pytest

from tests.factories_domain_model import make_decision, make_execution
from voscus.domain_model.execution import (
    Execution,
    ExecutionValidationError,
    reject_server_owned_execution_fields,
)

T0 = "2026-07-22T12:00:00+00:00"
T1 = "2026-07-22T12:00:05+00:00"

# Minimal valid extra fields to construct each status.
_STATUS_FIELDS = {
    "pending": {},
    "authorized": {"authorized_at": T0},
    "executing": {"started_at": T0},
    "succeeded": {"completed_at": T1},
    "failed": {"completed_at": T1, "failure_code": "err"},
    "cancelled": {"completed_at": T1, "cancelled_at": T1, "cancellation_reason": "stopped"},
    "timed_out": {"timed_out_at": T1},
    "unknown": {"unknown_at": T1},
}


def make_in(status: str, **extra):
    return make_execution(status=status, **{**_STATUS_FIELDS[status], **extra})


def test_minimum_valid_record():
    e = make_execution()
    assert e.status.value == "pending"
    assert e.completed_at is None
    assert e.attempt_number == 1


def test_full_valid_record():
    e = make_in(
        "succeeded", started_at=T0, authorized_at=T0,
        result_summary="Merged PR #42", result_reference="commit:abc123",
        idempotency_key="key-1", observed_effects={"files_changed": 3}, metadata={"m": 1},
    )
    assert e.result_reference == "commit:abc123"


def test_missing_required_field():
    with pytest.raises(TypeError):
        Execution(action_id="x")


@pytest.mark.parametrize("bad_id", ["", "not-a-uuid", 123])
def test_invalid_identifier_rejected(bad_id):
    with pytest.raises(ExecutionValidationError):
        make_execution(execution_id=bad_id)


def test_invalid_status_enum_rejected():
    with pytest.raises(ExecutionValidationError):
        make_execution(status="not-a-status")


def test_invalid_timestamp_rejected():
    with pytest.raises(ExecutionValidationError):
        make_execution(started_at="not-a-timestamp")


def test_unexpected_field_rejected_in_from_dict():
    data = make_execution().to_dict()
    data["unexpected_field"] = "boom"
    with pytest.raises(ExecutionValidationError):
        Execution.from_dict(data)


def test_invalid_metadata_rejected():
    with pytest.raises(ExecutionValidationError):
        make_execution(metadata="not-a-dict")


def test_serialization_round_trip():
    e = make_in("failed", failure_summary="connector rejected")
    restored = Execution.from_dict(e.to_dict())
    assert restored.to_dict() == e.to_dict()


def test_schema_version_mismatch_rejected():
    with pytest.raises(ExecutionValidationError):
        make_execution(schema_version="9.9")


def test_invalid_request_id_rejected():
    with pytest.raises(ExecutionValidationError):
        make_execution(request_id="bad\nrequest")


def test_attempt_number_must_be_positive():
    with pytest.raises(ExecutionValidationError):
        make_execution(attempt_number=0)


def test_retry_of_self_rejected():
    e = make_execution()
    with pytest.raises(ExecutionValidationError):
        make_execution(execution_id=e.execution_id, retry_of_execution_id=e.execution_id)


# --- Per-state lifecycle-timestamp invariants ------------------------------


@pytest.mark.parametrize("status", list(_STATUS_FIELDS))
def test_every_status_constructible(status):
    assert make_in(status).status.value == status


def test_terminal_states_require_completed_at():
    for status in ("succeeded", "failed", "cancelled"):
        with pytest.raises(ExecutionValidationError):
            make_in(status, completed_at=None)


def test_non_terminal_states_forbid_completed_at():
    with pytest.raises(ExecutionValidationError):
        make_in("executing", completed_at=T1)
    with pytest.raises(ExecutionValidationError):
        make_in("timed_out", completed_at=T1)


def test_authorized_requires_authorized_at_and_pending_forbids_it():
    with pytest.raises(ExecutionValidationError):
        make_execution(status="authorized", authorized_at=None)
    with pytest.raises(ExecutionValidationError):
        make_execution(status="pending", authorized_at=T0)


def test_executing_requires_started_at_and_pre_dispatch_forbids_it():
    with pytest.raises(ExecutionValidationError):
        make_execution(status="executing", started_at=None)
    with pytest.raises(ExecutionValidationError):
        make_in("authorized", started_at=T0)


def test_timed_out_requires_timed_out_at():
    with pytest.raises(ExecutionValidationError):
        make_execution(status="timed_out", timed_out_at=None)


def test_unknown_requires_unknown_at_and_never_implies_success():
    with pytest.raises(ExecutionValidationError):
        make_execution(status="unknown", unknown_at=None)
    e = make_in("unknown")
    assert e.status.value == "unknown" != "succeeded"


def test_cancelled_requires_cancelled_at_and_reason():
    with pytest.raises(ExecutionValidationError):
        make_execution(status="cancelled", completed_at=T1, cancelled_at=None, cancellation_reason="x")
    with pytest.raises(ExecutionValidationError):
        make_execution(status="cancelled", completed_at=T1, cancelled_at=T1, cancellation_reason=None)


def test_cancellation_reason_forbidden_when_not_cancelled():
    with pytest.raises(ExecutionValidationError):
        make_in("succeeded", cancellation_reason="nope")


def test_succeeded_forbids_failure_fields():
    with pytest.raises(ExecutionValidationError):
        make_in("succeeded", failure_code="timeout")


def test_failed_requires_failure_info():
    with pytest.raises(ExecutionValidationError):
        make_execution(status="failed", completed_at=T1)


def test_failure_fields_forbidden_when_not_failed():
    with pytest.raises(ExecutionValidationError):
        make_in("executing", failure_code="oops")


def test_timed_out_at_forbidden_before_timeout():
    with pytest.raises(ExecutionValidationError):
        make_in("executing", timed_out_at=T1)


def test_reconciled_outcome_may_carry_timeout_and_unknown_stamps():
    # A SUCCEEDED reached via EXECUTING -> TIMED_OUT -> UNKNOWN -> SUCCEEDED may
    # carry timed_out_at/unknown_at/last_reconciliation_attempt_at.
    e = make_in(
        "succeeded", started_at=T0, timed_out_at=T0, unknown_at=T0,
        last_reconciliation_attempt_at=T1,
    )
    assert e.timed_out_at is not None and e.unknown_at is not None


# --- Server-owned field guard (untyped create-request boundary) ------------


def test_reject_server_owned_execution_fields_rejects_request_fingerprint():
    with pytest.raises(ExecutionValidationError):
        reject_server_owned_execution_fields({"action_id": "a", "request_fingerprint": "deadbeef"})


@pytest.mark.parametrize("field", ["status", "execution_id", "attempt_number", "authorized_at"])
def test_reject_server_owned_execution_fields_rejects_each(field):
    with pytest.raises(ExecutionValidationError):
        reject_server_owned_execution_fields({field: "x"})


def test_reject_server_owned_execution_fields_allows_caller_fields():
    # A legitimate create request (no server-owned fields) passes cleanly.
    reject_server_owned_execution_fields(
        {"action_id": "a", "decision_id": "d", "executor_type": "connector",
         "executor_id": "gh", "request_id": "r", "idempotency_key": "k"}
    )
