"""Typed operator-provisioned Project model.

Both identifiers appear here and they are **not** interchangeable:

``project_id``    the immutable Voscus-generated identity. The authorization
                  subject and the foreign-key target.
``project_keys``  the caller-facing lookup keys that resolve to it. A Project
                  may carry several; each key resolves to exactly one Project.
                  This is the value an agent sends as ``project_key``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Mapping

from voscus_sdk.exceptions import VoscusValidationError
from voscus_sdk.models.common import ResponseMeta, as_mapping, parse_datetime

__all__ = ["Project"]


@dataclass(frozen=True, slots=True)
class Project:  # pylint: disable=too-many-instance-attributes
    """An operator-provisioned Project."""

    project_id: str
    name: str
    status: str
    created_at: datetime
    updated_at: datetime
    project_keys: tuple[str, ...] = ()
    description: str | None = None
    created_by: str | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)
    meta: ResponseMeta | None = None
    session_count: int | None = None
    run_count: int | None = None
    action_count: int | None = None

    @classmethod
    def from_response(cls, body: Any, *, meta: ResponseMeta) -> "Project":
        data = as_mapping(body, field="project")
        for key in ("project_id", "name", "status"):
            if not isinstance(data.get(key), str) or not data[key]:
                raise VoscusValidationError(f"{key} must be a non-empty string")
        keys = data.get("project_keys", [])
        if not isinstance(keys, list) or any(not isinstance(key, str) for key in keys):
            raise VoscusValidationError("project_keys must be a list of strings")
        metadata = data.get("metadata", {})
        if not isinstance(metadata, Mapping):
            raise VoscusValidationError("metadata must be an object")
        counts = {}
        for field_name in ("session_count", "run_count", "action_count"):
            value = data.get(field_name)
            if value is not None and (
                isinstance(value, bool) or not isinstance(value, int) or value < 0
            ):
                raise VoscusValidationError(
                    f"{field_name} must be a non-negative integer or null"
                )
            counts[field_name] = value
        return cls(
            project_id=data["project_id"],
            name=data["name"],
            status=data["status"],
            created_at=parse_datetime(data.get("created_at"), field="created_at"),
            updated_at=parse_datetime(data.get("updated_at"), field="updated_at"),
            project_keys=tuple(keys),
            description=data.get("description"),
            created_by=data.get("created_by"),
            metadata=dict(metadata),
            meta=meta,
            **counts,
        )
