"""Model validation tests for the canonical Session."""

from __future__ import annotations

import pytest

from tests.factories_domain_model import make_actor, make_project, make_session
from voscus.domain_model.session import Session, SessionValidationError


def test_minimum_valid_record():
    project = make_project()
    s = Session(project_id=project.project_id, actor=make_actor(), source="cli")
    assert s.status.value == "active"
    assert s.ended_at is None


def test_full_valid_record():
    s = make_session(external_session_id="ext-1", metadata={"k": "v"})
    assert s.external_session_id == "ext-1"


def test_missing_required_field_project_id():
    with pytest.raises(TypeError):
        Session(actor=make_actor(), source="cli")


@pytest.mark.parametrize("bad_id", ["", "not-a-uuid", 123])
def test_invalid_identifier_rejected(bad_id):
    with pytest.raises(SessionValidationError):
        make_session(project_id=bad_id)


def test_invalid_enum_status_rejected():
    with pytest.raises(SessionValidationError):
        make_session(status="not-a-status")


def test_invalid_timestamp_rejected():
    with pytest.raises(SessionValidationError):
        make_session(started_at="not-a-timestamp")


def test_ended_before_started_rejected():
    with pytest.raises(SessionValidationError):
        make_session(
            started_at="2026-07-22T12:00:00+00:00",
            ended_at="2026-07-22T11:00:00+00:00",
            status="completed",
        )


def test_active_status_with_ended_at_rejected():
    with pytest.raises(SessionValidationError):
        make_session(status="active", ended_at="2026-07-22T12:00:00+00:00")


def test_pending_status_with_ended_at_rejected():
    with pytest.raises(SessionValidationError):
        make_session(status="pending", ended_at="2026-07-22T12:00:00+00:00")


def test_completed_status_without_ended_at_rejected():
    with pytest.raises(SessionValidationError):
        make_session(status="completed", ended_at=None)


def test_completed_status_with_ended_at_accepted():
    s = make_session(status="completed", ended_at="2026-07-22T12:30:00+00:00")
    assert s.status.value == "completed"


def test_failed_status_requires_failure_code_or_summary():
    with pytest.raises(SessionValidationError):
        make_session(status="failed", ended_at="2026-07-22T12:30:00+00:00")


def test_failed_status_with_failure_summary_accepted():
    s = make_session(
        status="failed", ended_at="2026-07-22T12:30:00+00:00",
        failure_summary="agent crashed",
    )
    assert s.status.value == "failed"
    assert s.failure_summary == "agent crashed"


def test_failure_fields_require_failed_status():
    with pytest.raises(SessionValidationError):
        make_session(
            status="completed", ended_at="2026-07-22T12:30:00+00:00",
            failure_summary="should not be set",
        )


def test_unexpected_field_rejected_in_from_dict():
    data = make_session().to_dict()
    data["unexpected_field"] = "boom"
    with pytest.raises(SessionValidationError):
        Session.from_dict(data)


def test_invalid_metadata_rejected():
    with pytest.raises(SessionValidationError):
        make_session(metadata="not-a-dict")


def test_serialization_round_trip():
    s = make_session(metadata={"m": 1})
    restored = Session.from_dict(s.to_dict())
    assert restored.to_dict() == s.to_dict()


def test_schema_version_mismatch_rejected():
    with pytest.raises(SessionValidationError):
        make_session(schema_version="9.9")


def test_actor_must_be_actor_ref():
    project = make_project()
    with pytest.raises(SessionValidationError):
        Session(project_id=project.project_id, actor={"actor_type": "agent", "actor_id": "x"}, source="cli")
