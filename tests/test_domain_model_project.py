"""Model validation tests for the canonical Project (Phase 1 domain model)."""

from __future__ import annotations

import pytest

from tests.factories_domain_model import make_project
from voscus.domain_model.project import Project, ProjectValidationError


def test_minimum_valid_record():
    p = Project(name="voscus-core")
    assert p.name == "voscus-core"
    assert p.status.value == "active"
    assert p.schema_version == "1.0"


def test_full_valid_record():
    p = make_project(
        description="Voscus governance engine",
        default_policy_id="pol-1",
        default_policy_version="2026.06.09",
        settings={"k": "v"},
        metadata={"m": 1},
        created_by="alice",
    )
    assert p.description == "Voscus governance engine"
    assert p.created_by == "alice"


def test_missing_required_field_name():
    with pytest.raises(TypeError):
        Project()  # name is required (no default)


@pytest.mark.parametrize("bad_id", ["", "not-a-uuid", 123, None])
def test_invalid_identifier_rejected(bad_id):
    with pytest.raises(ProjectValidationError):
        Project(project_id=bad_id, name="x")


def test_invalid_enum_status_rejected():
    with pytest.raises(ProjectValidationError):
        make_project(status="not-a-status")


def test_invalid_timestamp_rejected():
    with pytest.raises(ProjectValidationError):
        make_project(created_at="not-a-timestamp")


def test_updated_at_before_created_at_rejected():
    with pytest.raises(ProjectValidationError):
        make_project(created_at="2026-07-22T12:00:00+00:00", updated_at="2026-07-21T12:00:00+00:00")


def test_unexpected_field_rejected_in_from_dict():
    data = make_project().to_dict()
    data["unexpected_field"] = "boom"
    with pytest.raises(ProjectValidationError):
        Project.from_dict(data)


def test_invalid_metadata_rejected():
    with pytest.raises(ProjectValidationError):
        make_project(metadata="not-a-dict")


def test_metadata_size_limit_enforced():
    with pytest.raises(ProjectValidationError):
        make_project(metadata={"blob": "x" * 20_000})


def test_serialization_round_trip():
    p = make_project(description="d", metadata={"m": 1})
    data = p.to_dict()
    restored = Project.from_dict(data)
    assert restored.to_dict() == data


def test_to_json_from_json_round_trip():
    p = make_project()
    restored = Project.from_json(p.to_json())
    assert restored.to_dict() == p.to_dict()


def test_schema_version_mismatch_rejected():
    with pytest.raises(ProjectValidationError):
        make_project(schema_version="0.9")


def test_archived_status_allowed():
    p = make_project(status="archived")
    assert p.status.value == "archived"
