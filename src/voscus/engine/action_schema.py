"""Universal connector-agnostic action schema for Voscus Core."""

from __future__ import annotations

from dataclasses import dataclass, field, fields, is_dataclass
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Any, Mapping, Self
from uuid import UUID, uuid4

from voscus.engine.types import (
    ACTION_FIELDS,
    ALLOWED_ACTION_TYPES,
    ALLOWED_EXECUTION_SCOPES,
    ALLOWED_REVERSIBILITY_DIFFICULTIES,
    CONTEXT_FIELDS,
    NORMALIZABLE_ACTION_FIELDS,
    PERMISSIONS_FIELDS,
    REVERSIBILITY_FIELDS,
    ActionType,
    ActionValidationError,
    ExecutionScope,
)
from voscus.engine.validation import (
    ensure_mapping,
    reject_unknown_keys,
    require_keys,
    validate_non_empty_string,
)

__all__ = [
    "SCHEMA_VERSION",
    "Action",
    "ActionContext",
    "ActionPermissions",
    "ActionReversibility",
    "ActionValidationError",
    "build_action_from_agent_input",
    "is_valid_action_type",
    "is_valid_execution_scope",
    "normalize_action_type",
    "normalize_execution_scope",
    "validate_action_dict",
]

SCHEMA_VERSION = "0.2.0"


def _utc_now() -> datetime:
    """Return the current UTC timestamp."""
    return datetime.now(UTC)


def _parse_uuid(value: UUID | str | None) -> UUID:
    """Parse a UUID value or generate one when no value is supplied."""
    if value is None:
        return uuid4()
    if isinstance(value, UUID):
        return value
    if isinstance(value, str):
        try:
            return UUID(value)
        except ValueError as exc:
            raise ActionValidationError("id must be a valid UUID string") from exc
    raise ActionValidationError("id must be a UUID, UUID string, or None")


def _parse_datetime(value: datetime | str | None) -> datetime:
    """Parse a datetime value or generate a UTC timestamp when omitted."""
    if value is None:
        return _utc_now()
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ActionValidationError("timestamp must be an ISO 8601 datetime string") from exc
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    raise ActionValidationError("timestamp must be a datetime, ISO 8601 string, or None")


def _parse_action_type(value: str | ActionType) -> str:
    """Normalize an action_type to its string value and validate it."""
    if isinstance(value, ActionType):
        return value.value
    if isinstance(value, str) and value in ALLOWED_ACTION_TYPES:
        return value
    allowed = ", ".join(sorted(ALLOWED_ACTION_TYPES))
    raise ActionValidationError(f"action_type must be one of: {allowed}")


def _parse_execution_scope(value: str | ExecutionScope) -> str:
    """Normalize an execution_scope to its string value and validate it."""
    if isinstance(value, ExecutionScope):
        return value.value
    if isinstance(value, str) and value in ALLOWED_EXECUTION_SCOPES:
        return value
    allowed = ", ".join(sorted(ALLOWED_EXECUTION_SCOPES))
    raise ActionValidationError(f"execution_scope must be one of: {allowed}")


def normalize_action_type(value: str | ActionType) -> str:
    """Return the validated string representation of an action type."""
    return _parse_action_type(value)


def is_valid_action_type(value: str | ActionType) -> bool:
    """Return True if value is a recognised action type."""
    if isinstance(value, ActionType):
        return True
    return isinstance(value, str) and value in ALLOWED_ACTION_TYPES


def normalize_execution_scope(value: str | ExecutionScope) -> str:
    """Return the validated string representation of an execution scope."""
    return _parse_execution_scope(value)


def is_valid_execution_scope(value: str | ExecutionScope) -> bool:
    """Return True if value is a recognised execution scope."""
    if isinstance(value, ExecutionScope):
        return True
    return isinstance(value, str) and value in ALLOWED_EXECUTION_SCOPES


def _serialize(value: Any) -> Any:
    """Serialize supported schema values into plain Python primitives."""
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, datetime):
        return value.isoformat()
    if is_dataclass(value) and not isinstance(value, type):
        return {
            schema_field.name: _serialize(getattr(value, schema_field.name))
            for schema_field in fields(value)
        }
    if isinstance(value, (list, tuple)):
        return [_serialize(item) for item in value]
    if isinstance(value, (dict, MappingProxyType)):
        return {key: _serialize(item) for key, item in value.items()}
    return value


@dataclass(kw_only=True, frozen=True)
class ActionContext:
    """Intent and runtime environment for an action."""

    goal: str
    plan: str | None
    environment: str

    def __post_init__(self) -> None:
        """Validate context invariants immediately after construction."""
        self.validate()

    def validate(self) -> None:
        """Validate context fields."""
        _validate_non_empty_string("context.goal", self.goal)
        if self.plan is not None and not isinstance(self.plan, str):
            raise ActionValidationError("context.plan must be a string or None")
        _validate_non_empty_string("context.environment", self.environment)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Self:
        """Create an action context from a dictionary."""
        ensure_mapping("context", data, ActionValidationError)
        reject_unknown_keys(data, CONTEXT_FIELDS, "context", ActionValidationError)
        require_keys(data, ["goal", "environment"], "context", ActionValidationError)
        return cls(
            goal=data["goal"],
            plan=data.get("plan"),
            environment=data["environment"],
        )


@dataclass(kw_only=True, frozen=True)
class ActionPermissions:
    """Permission posture that applies to an action."""

    roles: tuple[str, ...]
    can_override: bool
    requires_approval: bool

    def __post_init__(self) -> None:
        """Validate permission invariants immediately after construction."""
        self.validate()
        object.__setattr__(self, "roles", tuple(self.roles))

    def validate(self) -> None:
        """Validate permission fields."""
        if not isinstance(self.roles, (list, tuple)) or not all(
            isinstance(role, str) for role in self.roles
        ):
            raise ActionValidationError("permissions.roles must be a list of strings")
        _validate_bool("permissions.can_override", self.can_override)
        _validate_bool("permissions.requires_approval", self.requires_approval)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Self:
        """Create action permissions from a dictionary."""
        ensure_mapping("permissions", data, ActionValidationError)
        reject_unknown_keys(data, PERMISSIONS_FIELDS, "permissions", ActionValidationError)
        require_keys(
            data,
            ["roles", "can_override", "requires_approval"],
            "permissions",
            ActionValidationError,
        )
        return cls(
            roles=data["roles"],
            can_override=data["can_override"],
            requires_approval=data["requires_approval"],
        )


@dataclass(kw_only=True, frozen=True)
class ActionReversibility:
    """Reversal characteristics for an action."""

    is_reversible: bool
    difficulty: str
    time_estimate: str | None

    def __post_init__(self) -> None:
        """Validate reversibility invariants immediately after construction."""
        self.validate()

    def validate(self) -> None:
        """Validate reversibility fields."""
        _validate_bool("reversibility.is_reversible", self.is_reversible)
        if self.difficulty not in ALLOWED_REVERSIBILITY_DIFFICULTIES:
            allowed = ", ".join(sorted(ALLOWED_REVERSIBILITY_DIFFICULTIES))
            raise ActionValidationError(f"reversibility.difficulty must be one of: {allowed}")
        if self.time_estimate is not None:
            _validate_non_empty_string("reversibility.time_estimate", self.time_estimate)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Self:
        """Create action reversibility details from a dictionary."""
        ensure_mapping("reversibility", data, ActionValidationError)
        reject_unknown_keys(data, REVERSIBILITY_FIELDS, "reversibility", ActionValidationError)
        require_keys(
            data,
            ["is_reversible", "difficulty"],
            "reversibility",
            ActionValidationError,
        )
        return cls(
            is_reversible=data["is_reversible"],
            difficulty=data["difficulty"],
            time_estimate=data.get("time_estimate"),
        )


@dataclass(kw_only=True, frozen=True)
# pylint: disable=too-many-instance-attributes
class Action:
    """Universal normalized action emitted by any Voscus connector."""

    id: UUID = field(default_factory=uuid4)
    timestamp: datetime = field(default_factory=_utc_now)
    agent_id: str
    action_type: str
    execution_scope: str
    target_system: str
    target_resource: str
    context: ActionContext
    permissions: ActionPermissions
    reversibility: ActionReversibility
    payload: Mapping[str, Any]

    def __post_init__(self) -> None:
        """Normalize supported input forms and validate the action."""
        object.__setattr__(self, "id", _parse_uuid(self.id))
        object.__setattr__(self, "timestamp", _parse_datetime(self.timestamp))
        object.__setattr__(self, "action_type", _parse_action_type(self.action_type))
        object.__setattr__(self, "execution_scope", _parse_execution_scope(self.execution_scope))
        object.__setattr__(
            self, "context", _parse_nested(ActionContext, self.context, "context")
        )
        object.__setattr__(
            self,
            "permissions",
            _parse_nested(ActionPermissions, self.permissions, "permissions"),
        )
        object.__setattr__(
            self,
            "reversibility",
            _parse_nested(ActionReversibility, self.reversibility, "reversibility"),
        )
        self.validate()
        object.__setattr__(self, "payload", MappingProxyType(dict(self.payload)))

    def validate(self) -> None:
        """Validate required fields and basic schema types."""
        self._validate_required_fields()
        self._validate_identity_fields()
        self._validate_core_strings()
        self._validate_context()
        self._validate_permissions()
        self._validate_reversibility()

        if not isinstance(self.payload, (dict, MappingProxyType)):
            raise ActionValidationError("payload must be a dictionary")

    def _validate_required_fields(self) -> None:
        """Validate that all top-level action fields are present."""
        for required_field in fields(self):
            if getattr(self, required_field.name) is None:
                raise ActionValidationError(f"{required_field.name} is required")

    def _validate_identity_fields(self) -> None:
        """Validate generated or supplied identity fields."""
        if not isinstance(self.id, UUID):
            raise ActionValidationError("id must be a UUID")
        if not isinstance(self.timestamp, datetime):
            raise ActionValidationError("timestamp must be a datetime")

    def _validate_core_strings(self) -> None:
        """Validate required top-level string fields."""
        for field_name in ["agent_id", "target_system", "target_resource"]:
            _validate_non_empty_string(field_name, getattr(self, field_name))
        if self.action_type not in ALLOWED_ACTION_TYPES:
            allowed = ", ".join(sorted(ALLOWED_ACTION_TYPES))
            raise ActionValidationError(f"action_type must be one of: {allowed}")
        if self.execution_scope not in ALLOWED_EXECUTION_SCOPES:
            allowed = ", ".join(sorted(ALLOWED_EXECUTION_SCOPES))
            raise ActionValidationError(f"execution_scope must be one of: {allowed}")

    def _validate_context(self) -> None:
        """Validate nested action context fields."""
        if not isinstance(self.context, ActionContext):
            raise ActionValidationError("context must be an ActionContext")
        self.context.validate()

    def _validate_permissions(self) -> None:
        """Validate nested permissions fields."""
        if not isinstance(self.permissions, ActionPermissions):
            raise ActionValidationError("permissions must be ActionPermissions")
        self.permissions.validate()

    def _validate_reversibility(self) -> None:
        """Validate nested reversibility fields."""
        if not isinstance(self.reversibility, ActionReversibility):
            raise ActionValidationError("reversibility must be ActionReversibility")
        self.reversibility.validate()

    def to_dict(self) -> dict[str, Any]:
        """Serialize the action into a plain dictionary."""
        return _serialize(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Self:
        """Create an action from a dictionary, normalizing missing id/timestamp."""
        ensure_mapping("action", data, ActionValidationError)
        reject_unknown_keys(data, ACTION_FIELDS, "action", ActionValidationError)
        require_keys(data, sorted(NORMALIZABLE_ACTION_FIELDS), "action", ActionValidationError)
        return cls(
            id=data.get("id"),
            timestamp=data.get("timestamp"),
            agent_id=data["agent_id"],
            action_type=data["action_type"],
            execution_scope=data["execution_scope"],
            target_system=data["target_system"],
            target_resource=data["target_resource"],
            context=data["context"],
            permissions=data["permissions"],
            reversibility=data["reversibility"],
            payload=data["payload"],
        )


def validate_action_dict(data: dict[str, Any]) -> None:
    """Strictly validate a serialized connector action dictionary.

    Unlike from_dict, this requires id and timestamp to be explicitly present.
    """
    ensure_mapping("action", data, ActionValidationError)
    for field_name in ["id", "timestamp"]:
        if field_name not in data or data[field_name] is None:
            raise ActionValidationError(f"Missing required action field(s): {field_name}")
    Action.from_dict(data)


def build_action_from_agent_input(data: dict[str, Any]) -> Action:
    """Construct an Action from untrusted agent-supplied input, server-owning the id.

    The persisted ``action_id`` is the audit trust anchor and must not be
    controllable by the caller, so any agent-supplied ``id`` is dropped and a
    fresh server UUID is generated. The agent's declared ``timestamp`` is kept as
    an advisory field (the trusted server ingestion time is ``actions.created_at``).
    Every other field is validated exactly as ``Action.from_dict`` does, and the
    same ``ActionValidationError``/``BlastRadiusError`` propagate.

    This is the ingress factory for agent self-report (POST /decisions, POST
    /evaluate, ``voscus evaluate``). The connector path is deliberately NOT routed
    through here: connectors build ``Action`` directly with their own deterministic
    ``uuid5`` ids (webhook idempotency), which must be preserved.
    """
    ensure_mapping("action", data, ActionValidationError)
    sanitized = {key: value for key, value in data.items() if key != "id"}
    return Action.from_dict(sanitized)


def _parse_nested(schema: type[Any], value: Any, field_name: str) -> Any:
    """Parse a nested dataclass from either an instance or a dictionary."""
    if isinstance(value, schema):
        return value
    if isinstance(value, dict):
        return schema.from_dict(value)
    raise ActionValidationError(f"{field_name} must be a {schema.__name__} or dictionary")


def _validate_bool(name: str, value: Any) -> None:
    """Validate that a value is a boolean."""
    if not isinstance(value, bool):
        raise ActionValidationError(f"{name} must be a bool")


def _validate_non_empty_string(name: str, value: Any) -> None:
    """Validate that a value is a non-empty string after trimming whitespace."""
    validate_non_empty_string(name, value, ActionValidationError)
