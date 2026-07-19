"""Connector-derived observations for Voscus Core trust boundary enforcement.

SECURITY NOTE:
ConnectorObservation exists because agents cannot be trusted to self-report
risk-relevant attributes. Any field added here must represent information that
can be independently observed or derived by a connector, not supplied by the agent.

This object currently models Phase 0 risk-relevant observations only. It may
evolve into a more generic observation framework as the connector ecosystem grows.

Future work: per-field provenance (DERIVED / ASSERTED / INFERRED) to replace the
single-object model when mixed-trust observations are needed.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from voscus.engine.validation import (
    ensure_mapping,
    reject_unknown_keys,
    require_keys,
    validate_non_empty_string,
    validate_non_negative_int,
)

# ConnectorObservation.users_affected semantics: None = unknown / no trusted
# observation; 0 = trusted zero explicitly observed by a connector. The canonical
# SoftwareBlastRadius output preserves this distinction (affected_users: int | None) —
# unknown is never converted into a claimed zero.
_ALLOWED_BOOL_FIELDS = frozenset(
    {
        "secrets_detected",
        "ssl_disabled",
        "permission_escalation",
        "is_reversible",
        "critical",
        "files_changed_complete",
    }
)

_CONNECTOR_OBS_FIELDS = frozenset(
    {
        "source",
        "observed_at",
        "secrets_detected",
        "ssl_disabled",
        "permission_escalation",
        "environment",
        "is_reversible",
        "services",
        "users_affected",
        "critical",
        "recovery_time_minutes",
        "files_changed",
        "target_files",
        "files_changed_complete",
    }
)

_FILE_TUPLE_FIELDS = ("files_changed", "target_files")


class ConnectorObservationError(ValueError):
    """Raised when a ConnectorObservation fails validation."""


@dataclass(frozen=True, kw_only=True)
# A trust-boundary data record: the fields ARE the observation schema.
class ConnectorObservation:  # pylint: disable=too-many-instance-attributes
    """Independently derived risk-relevant observations from a connector.

    Connectors (GitHub, cloud, banking, CI) populate this object from external
    system state, independent of what the agent declared in action.payload.
    Only values in this object are trusted for risk and blast-radius calculations.

    All fields are optional. Only fields that are not None are used by the engines.
    When no observation is available, engines fall back to conservative defaults
    derived from action structural fields (action_type, execution_scope, reversibility,
    context.environment) — never from action.payload.

    Phase 0 note:
    There is no runtime enforcement that the connector actually observed these values
    independently. The trust guarantee is architectural: only ConnectorObservation
    values flow into risk/blast-radius calculations. Connectors are responsible for
    populating this from independent system state, not from agent self-report.
    Future phases may add attestation or cryptographic verification.
    """

    # Provenance
    source: str  # connector identifier e.g. "github", "cloud", "banking"
    observed_at: datetime | None = None

    # Security signals — independently detected by connector (e.g. secret scanner, TLS check)
    secrets_detected: bool | None = None
    ssl_disabled: bool | None = None
    permission_escalation: bool | None = None

    # Operational — independently verified environment name
    environment: str | None = None

    # Reversibility — connector-determined (e.g. DB has WAL, git commit is revertible)
    is_reversible: bool | None = None

    # Blast-radius signals — independently determined by connector
    services: list[str] | None = None
    users_affected: int | None = None  # None = unknown; 0 = trusted-zero
    critical: bool | None = None
    recovery_time_minutes: int | None = None

    # File-level signals — independently observed by connector.
    # files_changed: files the connector OBSERVED as changed (e.g. from webhook commit data).
    # target_files: files the action INTENDED to target, independently verified by a
    #   connector that can check intent (e.g. CI comparing a plan against a diff).
    #   Never populate both with identical copies of the same list.
    # files_changed_complete: whether files_changed is known-complete. False means the
    #   list may be truncated (e.g. GitHub webhooks for large pushes) — absence of a file
    #   must NOT be interpreted as proof it was unaffected. None = completeness unknown.
    files_changed: tuple[str, ...] | None = None
    target_files: tuple[str, ...] | None = None
    files_changed_complete: bool | None = None

    # Flat per-field validation ladder; splitting would reduce auditability.
    def __post_init__(self) -> None:  # pylint: disable=too-many-branches
        validate_non_empty_string("source", self.source, ConnectorObservationError)

        if self.observed_at is not None and not isinstance(self.observed_at, datetime):
            raise ConnectorObservationError("observed_at must be a datetime or None")

        for bool_field in _ALLOWED_BOOL_FIELDS:
            val = getattr(self, bool_field)
            if val is not None and not isinstance(val, bool):
                raise ConnectorObservationError(
                    f"{bool_field} must be a bool or None, got {type(val).__name__!r}"
                )

        if self.environment is not None:
            validate_non_empty_string("environment", self.environment, ConnectorObservationError)

        if self.services is not None:
            if not isinstance(self.services, list):
                raise ConnectorObservationError(
                    f"services must be a list or None, got {type(self.services).__name__!r}"
                )
            for i, svc in enumerate(self.services):
                if not isinstance(svc, str) or not svc.strip():
                    raise ConnectorObservationError(
                        f"services[{i}] must be a non-empty string"
                    )

        if self.users_affected is not None:
            validate_non_negative_int(
                "users_affected", self.users_affected, ConnectorObservationError
            )

        if self.recovery_time_minutes is not None:
            validate_non_negative_int(
                "recovery_time_minutes", self.recovery_time_minutes, ConnectorObservationError
            )

        for tuple_field in _FILE_TUPLE_FIELDS:
            val = getattr(self, tuple_field)
            if val is None:
                continue
            if not isinstance(val, tuple):
                raise ConnectorObservationError(
                    f"{tuple_field} must be a tuple of strings or None, "
                    f"got {type(val).__name__!r}"
                )
            for i, path in enumerate(val):
                if not isinstance(path, str) or not path.strip():
                    raise ConnectorObservationError(
                        f"{tuple_field}[{i}] must be a non-empty string"
                    )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible dictionary representation."""
        return {
            "source": self.source,
            "observed_at": self.observed_at.isoformat() if self.observed_at else None,
            "secrets_detected": self.secrets_detected,
            "ssl_disabled": self.ssl_disabled,
            "permission_escalation": self.permission_escalation,
            "environment": self.environment,
            "is_reversible": self.is_reversible,
            "services": list(self.services) if self.services is not None else None,
            "users_affected": self.users_affected,
            "critical": self.critical,
            "recovery_time_minutes": self.recovery_time_minutes,
            "files_changed": list(self.files_changed) if self.files_changed is not None else None,
            "target_files": list(self.target_files) if self.target_files is not None else None,
            "files_changed_complete": self.files_changed_complete,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ConnectorObservation:
        """Construct a ConnectorObservation from a plain dictionary."""
        ensure_mapping("ConnectorObservation", data, ConnectorObservationError)
        require_keys(data, ["source"], "ConnectorObservation", ConnectorObservationError)
        reject_unknown_keys(
            data, _CONNECTOR_OBS_FIELDS, "ConnectorObservation", ConnectorObservationError
        )

        observed_at_raw = data.get("observed_at")
        observed_at: datetime | None = None
        if observed_at_raw is not None:
            if isinstance(observed_at_raw, str):
                try:
                    parsed = datetime.fromisoformat(observed_at_raw.replace("Z", "+00:00"))
                    observed_at = parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
                except ValueError as exc:
                    raise ConnectorObservationError(
                        "observed_at must be an ISO 8601 datetime string"
                    ) from exc
            elif isinstance(observed_at_raw, datetime):
                observed_at = observed_at_raw
            else:
                raise ConnectorObservationError(
                    "observed_at must be an ISO 8601 datetime string or None"
                )

        def _as_tuple(name: str) -> tuple[str, ...] | None:
            raw = data.get(name)
            if raw is None:
                return None
            if not isinstance(raw, (list, tuple)):
                raise ConnectorObservationError(
                    f"{name} must be a list of strings or None, got {type(raw).__name__!r}"
                )
            return tuple(raw)

        return cls(
            source=data["source"],
            observed_at=observed_at,
            secrets_detected=data.get("secrets_detected"),
            ssl_disabled=data.get("ssl_disabled"),
            permission_escalation=data.get("permission_escalation"),
            environment=data.get("environment"),
            is_reversible=data.get("is_reversible"),
            services=data.get("services"),
            users_affected=data.get("users_affected"),
            critical=data.get("critical"),
            recovery_time_minutes=data.get("recovery_time_minutes"),
            files_changed=_as_tuple("files_changed"),
            target_files=_as_tuple("target_files"),
            files_changed_complete=data.get("files_changed_complete"),
        )

    def to_json(self) -> str:
        """Serialize to a JSON string."""
        return json.dumps(self.to_dict())

    @classmethod
    def from_json(cls, json_str: str) -> ConnectorObservation:
        """Deserialize from a JSON string."""
        return cls.from_dict(json.loads(json_str))
