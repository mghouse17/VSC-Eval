"""Canonical Project — the top-level Voscus governance boundary.

A Project is the unit a policy is bound to. Phase 0 has exactly one global
policy per deployment (a single PolicyProvider); Project.default_policy_id/
default_policy_version establish where a future multi-project deployment
would bind policy per-project, without requiring an Organization concept —
see docs/domain-model.md "Project" for the full rationale.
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
    validate_optional_string,
    validate_timestamp_order,
)
from voscus.domain_model.enums import ProjectStatus
from voscus.engine.serialization import JsonSerializable

__all__ = ["ProjectValidationError", "Project"]


class ProjectValidationError(DomainModelError):
    """Raised when a Project fails validation."""


_MAX_SETTINGS_BYTES = 16_384

_PROJECT_FIELDS = frozenset(
    {
        "project_id", "schema_version", "name", "description", "status",
        "default_policy_id", "default_policy_version", "settings", "metadata",
        "created_at", "updated_at", "created_by",
    }
)


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class Project(JsonSerializable):
    """A governance boundary: typically one repository, service, or
    deployment. See docs/domain-model.md "Project Lifecycle" for the
    active -> archived state-transition table.
    """

    project_id: str = field(default_factory=new_id)
    schema_version: str = CURRENT_SCHEMA_VERSION
    name: str
    description: str | None = None
    status: ProjectStatus = ProjectStatus.ACTIVE
    default_policy_id: str | None = None
    default_policy_version: str | None = None
    settings: Mapping[str, Any] = field(default_factory=dict)
    metadata: Mapping[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=utc_now)
    updated_at: datetime = field(default_factory=utc_now)
    created_by: str | None = None

    def __post_init__(self) -> None:  # pylint: disable=too-many-branches
        err = ProjectValidationError
        object.__setattr__(
            self, "project_id", validate_id("Project.project_id", self.project_id, err)
        )
        if self.schema_version != CURRENT_SCHEMA_VERSION:
            raise err(
                f"Project.schema_version must be {CURRENT_SCHEMA_VERSION!r}, "
                f"got {self.schema_version!r}"
            )
        object.__setattr__(self, "name", validate_non_empty_string("Project.name", self.name, err))
        object.__setattr__(
            self, "description",
            validate_optional_string("Project.description", self.description, err),
        )
        object.__setattr__(
            self, "status",
            coerce_enum(ProjectStatus, self.status, name="Project.status", error_type=err),
        )
        object.__setattr__(
            self, "default_policy_id",
            validate_optional_string("Project.default_policy_id", self.default_policy_id, err),
        )
        object.__setattr__(
            self, "default_policy_version",
            validate_optional_string(
                "Project.default_policy_version", self.default_policy_version, err
            ),
        )
        settings = validate_json_mapping(
            "Project.settings", self.settings, max_bytes=_MAX_SETTINGS_BYTES, error_type=err
        )
        object.__setattr__(self, "settings", MappingProxyType(settings))
        metadata = validate_json_mapping(
            "Project.metadata", self.metadata, max_bytes=MAX_METADATA_BYTES, error_type=err
        )
        object.__setattr__(self, "metadata", MappingProxyType(metadata))
        object.__setattr__(
            self, "created_at",
            parse_timestamp(self.created_at, name="Project.created_at", error_type=err),
        )
        object.__setattr__(
            self, "updated_at",
            parse_timestamp(self.updated_at, name="Project.updated_at", error_type=err),
        )
        validate_timestamp_order(
            earlier_name="created_at", earlier=self.created_at,
            later_name="updated_at", later=self.updated_at,
            error_type=err,
        )
        object.__setattr__(
            self, "created_by",
            validate_optional_string("Project.created_by", self.created_by, err),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "project_id": self.project_id,
            "schema_version": self.schema_version,
            "name": self.name,
            "description": self.description,
            "status": self.status.value,
            "default_policy_id": self.default_policy_id,
            "default_policy_version": self.default_policy_version,
            "settings": dict(self.settings),
            "metadata": dict(self.metadata),
            "created_at": format_utc(self.created_at),
            "updated_at": format_utc(self.updated_at),
            "created_by": self.created_by,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Project:
        if not isinstance(data, dict):
            raise ProjectValidationError("Project data must be a dictionary")
        unknown = sorted(set(data) - _PROJECT_FIELDS)
        if unknown:
            raise ProjectValidationError(f"Unknown Project field(s): {', '.join(unknown)}")
        if "name" not in data:
            raise ProjectValidationError("Project data is missing required field: name")
        try:
            status = ProjectStatus(data.get("status", ProjectStatus.ACTIVE.value))
        except ValueError as exc:
            raise ProjectValidationError(str(exc)) from exc
        kwargs: dict[str, Any] = {"name": data["name"], "status": status}
        for opt in (
            "project_id", "schema_version", "description", "default_policy_id",
            "default_policy_version", "settings", "metadata", "created_at",
            "updated_at", "created_by",
        ):
            if opt in data:
                kwargs[opt] = data[opt]
        return cls(**kwargs)
