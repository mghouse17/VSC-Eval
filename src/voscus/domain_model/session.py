"""Canonical Session — a bounded period of related activity within a Project.

A Session groups related Runs (one agent conversation, one IDE session, one
automation session). It is deliberately thinner than Run: a Session has no
outcome of its own (no success/failure), only a period of activity — see
docs/domain-model.md "Session vs. Run" for the full distinction and why both
objects exist.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from types import MappingProxyType
from typing import Any, Mapping

from voscus.domain_model.action import ActorRef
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
    validate_optional_string,
    validate_timestamp_order,
)
from voscus.domain_model.enums import TERMINAL_SESSION_STATUSES, SessionStatus
from voscus.engine.serialization import JsonSerializable

__all__ = ["SessionValidationError", "Session"]


class SessionValidationError(DomainModelError):
    """Raised when a Session fails validation."""


_SESSION_FIELDS = frozenset(
    {
        "session_id", "schema_version", "project_id", "external_session_id",
        "actor", "source", "status", "started_at", "ended_at",
        "failure_code", "failure_summary", "metadata", "created_at",
    }
)


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class Session(JsonSerializable):
    """A bounded period of related agent/human activity within one Project."""

    session_id: str = field(default_factory=new_id)
    schema_version: str = CURRENT_SCHEMA_VERSION
    project_id: str
    external_session_id: str | None = None
    actor: ActorRef
    source: str
    status: SessionStatus = SessionStatus.ACTIVE
    started_at: datetime = field(default_factory=utc_now)
    ended_at: datetime | None = None
    failure_code: str | None = None
    failure_summary: str | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=utc_now)

    def __post_init__(self) -> None:  # pylint: disable=too-many-branches
        err = SessionValidationError
        object.__setattr__(
            self, "session_id", validate_id("Session.session_id", self.session_id, err)
        )
        if self.schema_version != CURRENT_SCHEMA_VERSION:
            raise err(
                f"Session.schema_version must be {CURRENT_SCHEMA_VERSION!r}, "
                f"got {self.schema_version!r}"
            )
        object.__setattr__(
            self, "project_id", validate_id("Session.project_id", self.project_id, err)
        )
        if self.external_session_id is not None and (
            not isinstance(self.external_session_id, str) or not self.external_session_id.strip()
        ):
            raise err("Session.external_session_id must be a non-empty string or None")
        if not isinstance(self.actor, ActorRef):
            raise err("Session.actor must be an ActorRef")
        object.__setattr__(
            self, "source", validate_non_empty_string("Session.source", self.source, err)
        )
        object.__setattr__(
            self, "status",
            coerce_enum(SessionStatus, self.status, name="Session.status", error_type=err),
        )
        object.__setattr__(
            self, "started_at",
            parse_timestamp(self.started_at, name="Session.started_at", error_type=err),
        )
        object.__setattr__(
            self, "ended_at",
            parse_timestamp(
                self.ended_at, name="Session.ended_at", error_type=err, allow_none=True
            ),
        )
        validate_timestamp_order(
            earlier_name="started_at", earlier=self.started_at,
            later_name="ended_at", later=self.ended_at,
            error_type=err,
        )
        if self.ended_at is not None and self.status in (
            SessionStatus.PENDING, SessionStatus.ACTIVE
        ):
            raise err("Session.status must not be PENDING or ACTIVE when ended_at is set")
        if self.ended_at is None and self.status in TERMINAL_SESSION_STATUSES:
            raise err(f"Session.status {self.status.value!r} requires ended_at to be set")
        if self.status == SessionStatus.FAILED and not self.failure_code and not (
            self.failure_summary
        ):
            raise err("Session.status FAILED requires failure_code or failure_summary")
        if self.status != SessionStatus.FAILED and (self.failure_code or self.failure_summary):
            raise err("Session.failure_code/failure_summary require status FAILED")
        object.__setattr__(
            self, "failure_code",
            validate_optional_string("Session.failure_code", self.failure_code, err),
        )
        object.__setattr__(
            self, "failure_summary",
            validate_optional_string("Session.failure_summary", self.failure_summary, err),
        )
        metadata = validate_json_mapping(
            "Session.metadata", self.metadata, max_bytes=MAX_METADATA_BYTES, error_type=err
        )
        object.__setattr__(self, "metadata", MappingProxyType(metadata))
        object.__setattr__(
            self, "created_at",
            parse_timestamp(self.created_at, name="Session.created_at", error_type=err),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "schema_version": self.schema_version,
            "project_id": self.project_id,
            "external_session_id": self.external_session_id,
            "actor": self.actor.to_dict(),
            "source": self.source,
            "status": self.status.value,
            "started_at": self.started_at.isoformat(),
            "ended_at": self.ended_at.isoformat() if self.ended_at else None,
            "failure_code": self.failure_code,
            "failure_summary": self.failure_summary,
            "metadata": dict(self.metadata),
            "created_at": self.created_at.isoformat(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Session:
        if not isinstance(data, dict):
            raise SessionValidationError("Session data must be a dictionary")
        unknown = sorted(set(data) - _SESSION_FIELDS)
        if unknown:
            raise SessionValidationError(f"Unknown Session field(s): {', '.join(unknown)}")
        missing = [k for k in ("project_id", "actor", "source") if k not in data]
        if missing:
            raise SessionValidationError(
                f"Session data is missing required field(s): {', '.join(missing)}"
            )
        try:
            status = SessionStatus(data.get("status", SessionStatus.ACTIVE.value))
        except ValueError as exc:
            raise SessionValidationError(str(exc)) from exc
        kwargs: dict[str, Any] = {
            "project_id": data["project_id"],
            "actor": ActorRef.from_dict(data["actor"]),
            "source": data["source"],
            "status": status,
        }
        for opt in (
            "session_id", "schema_version", "external_session_id", "started_at",
            "ended_at", "failure_code", "failure_summary", "metadata", "created_at",
        ):
            if opt in data:
                kwargs[opt] = data[opt]
        return cls(**kwargs)
