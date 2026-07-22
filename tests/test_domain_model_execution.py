"""Model validation tests for the canonical Execution."""

from __future__ import annotations

import pytest

from tests.factories_domain_model import make_decision, make_execution
from voscus.domain_model.execution import Execution, ExecutionValidationError


def test_minimum_valid_record():
    e = make_execution()
    assert e.status.value == "pending"
    assert e.completed_at is None


def test_full_valid_record():
    e = make_execution(
        status="succeeded", started_at="2026-07-22T12:00:00+00:00", completed_at="2026-07-22T12:00:05+00:00",
        result_summary="Merged PR #42", result_reference="commit:abc123", idempotency_key="key-1",
        observed_effects={"files_changed": 3}, metadata={"m": 1},
    )
    assert e.result_reference == "commit:abc123"


def test_missing_required_field():
    with pytest.raises(TypeError):
        Execution(action_id="x")


@pytest.mark.parametrize("bad_id", ["", "not-a-uuid", 123])
def test_invalid_identifier_rejected(bad_id):
    decision = make_decision()
    with pytest.raises(ExecutionValidationError):
        Execution(action_id=bad_id, decision_id=decision.decision_id, executor="github-connector")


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
    e = make_execution(status="failed", completed_at="2026-07-22T12:00:05+00:00", failure_code="timeout")
    restored = Execution.from_dict(e.to_dict())
    assert restored.to_dict() == e.to_dict()


def test_schema_version_mismatch_rejected():
    with pytest.raises(ExecutionValidationError):
        make_execution(schema_version="9.9")


# --- Execution-specific invariants -----------------------------------------


def test_terminal_status_requires_completed_at():
    with pytest.raises(ExecutionValidationError):
        make_execution(status="succeeded", completed_at=None)


def test_non_terminal_status_forbids_completed_at():
    with pytest.raises(ExecutionValidationError):
        make_execution(status="started", completed_at="2026-07-22T12:00:05+00:00")


def test_succeeded_status_forbids_failure_fields():
    with pytest.raises(ExecutionValidationError):
        make_execution(status="succeeded", completed_at="2026-07-22T12:00:05+00:00", failure_code="timeout")


def test_failed_status_requires_failure_info():
    with pytest.raises(ExecutionValidationError):
        make_execution(status="failed", completed_at="2026-07-22T12:00:05+00:00")


def test_unknown_status_never_implies_success():
    e = make_execution(status="unknown", completed_at="2026-07-22T12:00:05+00:00")
    assert e.status.value == "unknown"
    assert e.status.value != "succeeded"


@pytest.mark.parametrize("status", ["pending", "started", "succeeded", "failed", "cancelled", "timed_out", "unknown"])
def test_every_status_constructible_with_valid_matching_fields(status):
    kwargs = {"status": status}
    terminal = status in {"succeeded", "failed", "cancelled", "timed_out", "unknown"}
    if terminal:
        kwargs["completed_at"] = "2026-07-22T12:00:05+00:00"
    if status == "failed":
        kwargs["failure_code"] = "err"
    e = make_execution(**kwargs)
    assert e.status.value == status
