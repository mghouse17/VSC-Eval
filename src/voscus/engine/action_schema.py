"""Universal connector-agnostic action schema for Voscus Core."""

from __future__ import annotations

from dataclasses import dataclass, field, fields, is_dataclass
from datetime import UTC, datetime
from enum import Enum
from typing import Any, Self
from uuid import UUID, uuid4


class ActionType(str, Enum):
    """Universal action categories for normalizing connector-specific operations."""

    CODE_WRITE = "code_write"
    CONFIG_CHANGE = "config_change"
    DATA_ACCESS = "data_access"
    DATA_MUTATE = "data_mutate"
    PERMISSION_GRANT = "permission_grant"
    GOVERNANCE_DECISION = "governance_decision"


class ExecutionScope(str, Enum):
    """Blast radius of an action, used for risk scoring and policy evaluation."""

    LOCAL = "local"
    REPOSITORY = "repository"
    TENANT = "tenant"
    PRODUCTION = "production"
    ORGANIZATION = "organization"
    GLOBAL = "global"


ALLOWED_ACTION_TYPES = frozenset(t.value for t in ActionType)
ALLOWED_EXECUTION_SCOPES = frozenset(t.value for t in ExecutionScope)

ALLOWED_REVERSIBILITY_DIFFICULTIES = frozenset(
    {
        "easy",
        "medium",
        "hard",
        "irreversible",
    }
)

ACTION_FIELDS = frozenset(
    {
        "id",
        "timestamp",
        "agent_id",
        "action_type",
        "execution_scope",
        "target_system",
        "target_resource",
        "context",
        "permissions",
        "reversibility",
        "payload",
    }
)

CONTEXT_FIELDS = frozenset({"goal", "plan", "environment"})
PERMISSIONS_FIELDS = frozenset({"roles", "can_override", "requires_approval"})
REVERSIBILITY_FIELDS = frozenset({"is_reversible", "difficulty", "time_estimate"})
REQUIRED_ACTION_FIELDS = frozenset(ACTION_FIELDS)
NORMALIZABLE_ACTION_FIELDS = ACTION_FIELDS - {"id", "timestamp"}

_DOMAIN_ACTION_MAP: dict[str, dict[str, ActionType]] = {
    "github": {
        "create_pr": ActionType.CODE_WRITE,
        "merge_pr": ActionType.CODE_WRITE,
        "modify_workflow": ActionType.CONFIG_CHANGE,
        "change_branch_protection": ActionType.PERMISSION_GRANT,
    },
    "banking": {
        "view_customer_record": ActionType.DATA_ACCESS,
        "update_customer_record": ActionType.DATA_MUTATE,
        "approve_loan": ActionType.GOVERNANCE_DECISION,
        "reject_loan": ActionType.GOVERNANCE_DECISION,
    },
    "cloud": {
        "read_s3_bucket": ActionType.DATA_ACCESS,
        "delete_s3_object": ActionType.DATA_MUTATE,
        "change_iam_policy": ActionType.PERMISSION_GRANT,
        "update_security_group": ActionType.CONFIG_CHANGE,
    },
}


class ActionValidationError(ValueError):
    """Raised when an action does not match the universal action schema."""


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


def map_domain_action_to_action_type(domain: str, raw_action: str) -> ActionType:
    """Map a connector-specific raw action name to a universal ActionType."""
    domain_map = _DOMAIN_ACTION_MAP.get(domain.lower())
    if domain_map is None:
        raise ActionValidationError(f"Unknown domain: {domain!r}")
    action_type = domain_map.get(raw_action.lower())
    if action_type is None:
        raise ActionValidationError(
            f"Unknown action {raw_action!r} for domain {domain!r}"
        )
    return action_type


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
    if isinstance(value, list):
        return [_serialize(item) for item in value]
    if isinstance(value, dict):
        return {key: _serialize(item) for key, item in value.items()}
    return value


@dataclass(kw_only=True)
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
        _ensure_mapping("context", data)
        _reject_unknown_keys(data, CONTEXT_FIELDS, "context")
        _require_keys(data, ["goal", "environment"], "context")
        return cls(
            goal=data["goal"],
            plan=data.get("plan"),
            environment=data["environment"],
        )


@dataclass(kw_only=True)
class ActionPermissions:
    """Permission posture that applies to an action."""

    roles: list[str]
    can_override: bool
    requires_approval: bool

    def __post_init__(self) -> None:
        """Validate permission invariants immediately after construction."""
        self.validate()

    def validate(self) -> None:
        """Validate permission fields."""
        if not isinstance(self.roles, list) or not all(
            isinstance(role, str) for role in self.roles
        ):
            raise ActionValidationError("permissions.roles must be a list of strings")
        _validate_bool("permissions.can_override", self.can_override)
        _validate_bool("permissions.requires_approval", self.requires_approval)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Self:
        """Create action permissions from a dictionary."""
        _ensure_mapping("permissions", data)
        _reject_unknown_keys(data, PERMISSIONS_FIELDS, "permissions")
        _require_keys(data, ["roles", "can_override", "requires_approval"], "permissions")
        return cls(
            roles=data["roles"],
            can_override=data["can_override"],
            requires_approval=data["requires_approval"],
        )


@dataclass(kw_only=True)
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
        if self.time_estimate is not None and not isinstance(self.time_estimate, str):
            raise ActionValidationError("reversibility.time_estimate must be a string or None")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Self:
        """Create action reversibility details from a dictionary."""
        _ensure_mapping("reversibility", data)
        _reject_unknown_keys(data, REVERSIBILITY_FIELDS, "reversibility")
        _require_keys(data, ["is_reversible", "difficulty"], "reversibility")
        return cls(
            is_reversible=data["is_reversible"],
            difficulty=data["difficulty"],
            time_estimate=data.get("time_estimate"),
        )


@dataclass(kw_only=True)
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
    payload: dict[str, Any]

    def __post_init__(self) -> None:
        """Normalize supported input forms and validate the action."""
        self.id = _parse_uuid(self.id)
        self.timestamp = _parse_datetime(self.timestamp)
        self.action_type = _parse_action_type(self.action_type)
        self.execution_scope = _parse_execution_scope(self.execution_scope)
        self.context = _parse_nested(ActionContext, self.context, "context")
        self.permissions = _parse_nested(ActionPermissions, self.permissions, "permissions")
        self.reversibility = _parse_nested(
            ActionReversibility,
            self.reversibility,
            "reversibility",
        )
        self.validate()

    def validate(self) -> None:
        """Validate required fields and basic schema types."""
        self._validate_required_fields()
        self._validate_identity_fields()
        self._validate_core_strings()
        self._validate_context()
        self._validate_permissions()
        self._validate_reversibility()

        if not isinstance(self.payload, dict):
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
        _ensure_mapping("action", data)
        _reject_unknown_keys(data, ACTION_FIELDS, "action")
        _require_keys(data, sorted(NORMALIZABLE_ACTION_FIELDS), "action")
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
    """Strictly validate a serialized connector action dictionary."""
    _ensure_mapping("action", data)
    _reject_unknown_keys(data, ACTION_FIELDS, "action")
    _require_keys(data, sorted(REQUIRED_ACTION_FIELDS), "action")
    _parse_uuid(data["id"])
    _parse_datetime(data["timestamp"])
    _validate_non_empty_string("agent_id", data["agent_id"])
    _parse_action_type(data["action_type"])
    _parse_execution_scope(data["execution_scope"])
    _validate_non_empty_string("target_system", data["target_system"])
    _validate_non_empty_string("target_resource", data["target_resource"])
    ActionContext.from_dict(data["context"])
    ActionPermissions.from_dict(data["permissions"])
    ActionReversibility.from_dict(data["reversibility"])
    if not isinstance(data["payload"], dict):
        raise ActionValidationError("payload must be a dictionary")


def _parse_nested(schema: type[Any], value: Any, field_name: str) -> Any:
    """Parse a nested dataclass from either an instance or a dictionary."""
    if isinstance(value, schema):
        value.validate()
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
    if not isinstance(value, str) or not value.strip():
        raise ActionValidationError(f"{name} must be a non-empty string")


def _ensure_mapping(name: str, value: Any) -> None:
    """Raise a validation error when a value is not a dictionary."""
    if not isinstance(value, dict):
        raise ActionValidationError(f"{name} must be a dictionary")


def _require_keys(data: dict[str, Any], keys: list[str], scope: str) -> None:
    """Raise a validation error when required dictionary keys are missing."""
    missing = [key for key in keys if key not in data or data[key] is None]
    if missing:
        missing_fields = ", ".join(missing)
        raise ActionValidationError(f"Missing required {scope} field(s): {missing_fields}")


def _reject_unknown_keys(data: dict[str, Any], allowed_keys: frozenset[str], scope: str) -> None:
    """Raise a validation error when a dictionary contains fields outside the schema."""
    unknown = sorted(set(data) - allowed_keys)
    if unknown:
        unknown_fields = ", ".join(unknown)
        raise ActionValidationError(f"Unknown {scope} field(s): {unknown_fields}")
