"""Model validation tests for the canonical Run."""

from __future__ import annotations

import pytest

from tests.factories_domain_model import make_project, make_run, make_session
from voscus.domain_model.run import Run, RunValidationError


def test_minimum_valid_record():
    project = make_project()
    session = make_session(project_id=project.project_id)
    r = Run(project_id=project.project_id, session_id=session.session_id, run_type="agent_task", initiated_by="agent-1")
    assert r.status.value == "pending"
    assert r.completed_at is None


def test_full_valid_record():
    r = make_run(external_run_id="job-1", sequence_number=2, metadata={"k": "v"})
    assert r.external_run_id == "job-1"
    assert r.sequence_number == 2


def test_missing_required_field():
    with pytest.raises(TypeError):
        Run(run_type="agent_task", initiated_by="agent-1")


@pytest.mark.parametrize("bad_id", ["", "not-a-uuid", 123])
def test_invalid_identifier_rejected(bad_id):
    project = make_project()
    session = make_session(project_id=project.project_id)
    with pytest.raises(RunValidationError):
        Run(project_id=bad_id, session_id=session.session_id, run_type="agent_task", initiated_by="agent-1")


def test_invalid_enum_status_rejected():
    with pytest.raises(RunValidationError):
        make_run(status="not-a-status")


def test_invalid_timestamp_rejected():
    with pytest.raises(RunValidationError):
        make_run(started_at="not-a-timestamp")


def test_terminal_status_requires_completed_at():
    with pytest.raises(RunValidationError):
        make_run(status="succeeded", completed_at=None)


def test_non_terminal_status_forbids_completed_at():
    with pytest.raises(RunValidationError):
        make_run(status="running", completed_at="2026-07-22T12:00:00+00:00")


def test_failed_status_requires_failure_info():
    with pytest.raises(RunValidationError):
        make_run(status="failed", completed_at="2026-07-22T12:00:00+00:00")


def test_failed_status_with_failure_code_accepted():
    r = make_run(status="failed", completed_at="2026-07-22T12:00:00+00:00", failure_code="timeout")
    assert r.status.value == "failed"


def test_non_failed_status_forbids_failure_fields():
    with pytest.raises(RunValidationError):
        make_run(status="succeeded", completed_at="2026-07-22T12:00:00+00:00", failure_code="x")


def test_self_referencing_retry_rejected():
    project = make_project()
    session = make_session(project_id=project.project_id)
    r = make_run(project_id=project.project_id, session_id=session.session_id)
    with pytest.raises(RunValidationError):
        make_run(project_id=project.project_id, session_id=session.session_id, retry_of_run_id=r.run_id, run_id=r.run_id)


def test_negative_sequence_number_rejected():
    with pytest.raises(RunValidationError):
        make_run(sequence_number=-1)


def test_unexpected_field_rejected_in_from_dict():
    data = make_run().to_dict()
    data["unexpected_field"] = "boom"
    with pytest.raises(RunValidationError):
        Run.from_dict(data)


def test_invalid_metadata_rejected():
    with pytest.raises(RunValidationError):
        make_run(metadata=["not", "a", "dict"])


def test_serialization_round_trip():
    r = make_run(status="succeeded", completed_at="2026-07-22T12:05:00+00:00", metadata={"m": 1})
    restored = Run.from_dict(r.to_dict())
    assert restored.to_dict() == r.to_dict()


def test_schema_version_mismatch_rejected():
    with pytest.raises(RunValidationError):
        make_run(schema_version="2.0")


def test_retry_creates_new_run_id():
    original = make_run()
    retry = make_run(
        project_id=original.project_id, session_id=original.session_id, retry_of_run_id=original.run_id,
    )
    assert retry.run_id != original.run_id
    assert retry.retry_of_run_id == original.run_id
