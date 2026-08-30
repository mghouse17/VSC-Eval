"""Canonical Action — the Phase 1 governance envelope around Phase 0's
engine-internal ``voscus.engine.action_schema.Action``.

Relationship to the Phase 0 engine Action (read this before editing):

    voscus.engine.action_schema.Action is the frozen, load-bearing contract the
    deterministic engine (policy, risk, blast-radius, decision) already
    validates against. It is NOT rewritten by this module — Phase 0 behavior
    is preserved exactly.

    voscus.domain_model.action.Action is a strictly larger envelope: it adds
    the fields Phase 1 needs (action_id identity, project/session/run
    linkage, a structured actor and target, a source/ingress label, and
    metadata) while reusing the engine's own ActionContext, ActionPermissions,
    and ActionReversibility value objects UNCHANGED for the fields the engine
    floors and risk engine actually read (context.goal/plan/environment,
    permissions.*, reversibility.*). Reusing them (rather than re-declaring
    equivalent fields) is what makes ``to_engine_action()`` a lossless,
    trivially-correct projection — see docs/domain-model.md "Action:
    Engine Compatibility".
"""

from __future__ import annotations

from dataclasses import dataclass, field, fields
from datetime import datetime
from types import MappingProxyType
from typing import Any, Mapping
from uuid import UUID

from voscus.domain_model.common import (
    format_utc,
    CURRENT_SCHEMA_VERSION,
    MAX_METADATA_BYTES,
    MAX_PARAMETERS_BYTES,
    DomainModelError,
    coerce_enum,
    new_id,
    parse_timestamp,
    utc_now,
    validate_id,
    validate_json_mapping,
    validate_non_empty_string,
    validate_optional_id,
    validate_optional_string,
)
from voscus.domain_model.enums import (
    ActionOrigin,
    ActionType,
    ActorType,
    ExecutionScope,
)
from voscus.engine.action_schema import (
    Action as EngineAction,
)
from voscus.engine.action_schema import (
    ActionContext,
    ActionPermissions,
    ActionReversibility,
)
from voscus.engine.serialization import JsonSerializable

__all__ = [
    "ActionEnvelopeValidationError",
    "ActorRef",
    "TargetRef",
    "Action",
]


class ActionEnvelopeValidationError(DomainModelError):
    """Raised when a canonical Action (or its Actor/Target) fails validation."""


_ACTOR_FIELDS = frozenset(
    {"actor_type", "actor_id", "agent_name", "agent_version", "principal"}
)
_TARGET_FIELDS = frozenset({"resource_type", "resource_id", "provider", "scope"})


@dataclass(frozen=True, kw_only=True)
class ActorRef:
    """Identifies who or what proposed/executed an Action.

    actor_id is the same value the engine reads as ``agent_id`` — it must
    remain stable across an actor's actions so risk/audit history keyed on it
    stays coherent (see docs/domain-model.md "Actor Identity").
    """

    actor_type: ActorType
    actor_id: str
    agent_name: str | None = None
    agent_version: str | None = None
    principal: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.actor_type, ActorType):
            raise ActionEnvelopeValidationError(
                f"ActorRef.actor_type must be an ActorType, got {type(self.actor_type).__name__!r}"
            )
        validate_non_empty_string("ActorRef.actor_id", self.actor_id, ActionEnvelopeValidationError)
        for name in ("agent_name", "agent_version", "principal"):
            validate_optional_string(
                f"ActorRef.{name}", getattr(self, name), ActionEnvelopeValidationError
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "actor_type": self.actor_type.value,
            "actor_id": self.actor_id,
            "agent_name": self.agent_name,
            "agent_version": self.agent_version,
            "principal": self.principal,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ActorRef:
        if not isinstance(data, dict):
            raise ActionEnvelopeValidationError("actor must be a dictionary")
        unknown = sorted(set(data) - _ACTOR_FIELDS)
        if unknown:
            raise ActionEnvelopeValidationError(f"Unknown actor field(s): {', '.join(unknown)}")
        if "actor_type" not in data or "actor_id" not in data:
            raise ActionEnvelopeValidationError("actor requires actor_type and actor_id")
        raw_type = data["actor_type"]
        try:
            actor_type = raw_type if isinstance(raw_type, ActorType) else ActorType(raw_type)
        except ValueError as exc:
            allowed = ", ".join(sorted(t.value for t in ActorType))
            raise ActionEnvelopeValidationError(
                f"actor.actor_type must be one of: {allowed}"
            ) from exc
        return cls(
            actor_type=actor_type,
            actor_id=data["actor_id"],
            agent_name=data.get("agent_name"),
            agent_version=data.get("agent_version"),
            principal=data.get("principal"),
        )


@dataclass(frozen=True, kw_only=True)
class TargetRef:
    """Identifies the resource an Action operates on.

    provider/resource_id are the same values the engine reads as
    target_system/target_resource. ``scope`` is an OPTIONAL, finer-grained
    label distinct from Action.execution_scope: execution_scope is the
    engine's blast-radius/policy input (local/repository/.../global);
    ``scope`` (when present) is free-form connector context such as a branch
    name or account tier. Conflating the two was one of the ambiguities this
    schema is required to resolve — see docs/domain-model.md "Scope
    Disambiguation".
    """

    resource_type: str
    resource_id: str
    provider: str
    scope: str | None = None

    def __post_init__(self) -> None:
        validate_non_empty_string(
            "TargetRef.resource_type", self.resource_type, ActionEnvelopeValidationError
        )
        validate_non_empty_string(
            "TargetRef.resource_id", self.resource_id, ActionEnvelopeValidationError
        )
        validate_non_empty_string(
            "TargetRef.provider", self.provider, ActionEnvelopeValidationError
        )
        validate_optional_string("TargetRef.scope", self.scope, ActionEnvelopeValidationError)

    def to_dict(self) -> dict[str, Any]:
        return {
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "provider": self.provider,
            "scope": self.scope,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TargetRef:
        if not isinstance(data, dict):
            raise ActionEnvelopeValidationError("target must be a dictionary")
        unknown = sorted(set(data) - _TARGET_FIELDS)
        if unknown:
            raise ActionEnvelopeValidationError(f"Unknown target field(s): {', '.join(unknown)}")
        missing = [k for k in ("resource_type", "resource_id", "provider") if k not in data]
        if missing:
            raise ActionEnvelopeValidationError(
                f"target is missing required field(s): {', '.join(missing)}"
            )
        return cls(
            resource_type=data["resource_type"],
            resource_id=data["resource_id"],
            provider=data["provider"],
            scope=data.get("scope"),
        )


_ACTION_FIELDS = frozenset(
    {
        "action_id",
        "schema_version",
        "project_id",
        "session_id",
        "run_id",
        "initiated_by",
        "actor",
        "action_type",
        "target",
        "execution_scope",
        "context",
        "permissions",
        "reversibility",
        "parameters",
        "requested_at",
        "source",
        "metadata",
    }
)


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class Action(JsonSerializable):
    """Canonical Phase 1 Action envelope. Immutable historical record.

    Any semantic change to an action's meaning must produce a NEW Action with
    a new action_id — this dataclass is never mutated in place (frozen=True),
    and no ``replace``-style helper is provided that preserves action_id,
    to avoid accidentally encouraging silent field mutation. See
    docs/domain-model.md invariant "Changing the semantic contents of an
    Action must create a new Action ID".
    """

    action_id: str = field(default_factory=new_id)
    schema_version: str = CURRENT_SCHEMA_VERSION
    project_id: str | None = None
    session_id: str | None = None
    run_id: str | None = None
    initiated_by: ActionOrigin | None = None
    actor: ActorRef
    action_type: ActionType
    target: TargetRef
    execution_scope: ExecutionScope
    context: ActionContext
    permissions: ActionPermissions
    reversibility: ActionReversibility
    parameters: Mapping[str, Any]
    requested_at: datetime = field(default_factory=utc_now)
    source: str
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:  # pylint: disable=too-many-branches
        err = ActionEnvelopeValidationError
        object.__setattr__(self, "action_id", _validate_action_id(self.action_id))
        if self.schema_version != CURRENT_SCHEMA_VERSION:
            raise err(
                f"Action.schema_version must be {CURRENT_SCHEMA_VERSION!r}, "
                f"got {self.schema_version!r}"
            )
        object.__setattr__(
            self, "project_id",
            validate_optional_id("Action.project_id", self.project_id, err),
        )
        object.__setattr__(
            self, "session_id",
            validate_optional_id("Action.session_id", self.session_id, err),
        )
        object.__setattr__(
            self, "run_id", validate_optional_id("Action.run_id", self.run_id, err)
        )
        # Optional CLOSED vocabulary: coerce_enum rejects None outright, so the
        # None case is handled before it is reached. None means "origin not
        # recorded", which is also how every pre-035 row reads.
        if self.initiated_by is not None:
            object.__setattr__(
                self, "initiated_by",
                coerce_enum(
                    ActionOrigin, self.initiated_by,
                    name="Action.initiated_by", error_type=err,
                ),
            )
        if not isinstance(self.actor, ActorRef):
            raise err("Action.actor must be an ActorRef")
        object.__setattr__(
            self, "action_type",
            coerce_enum(ActionType, self.action_type, name="Action.action_type", error_type=err),
        )
        if not isinstance(self.target, TargetRef):
            raise err("Action.target must be a TargetRef")
        object.__setattr__(
            self, "execution_scope",
            coerce_enum(
                ExecutionScope, self.execution_scope,
                name="Action.execution_scope", error_type=err,
            ),
        )
        if not isinstance(self.context, ActionContext):
            raise err("Action.context must be an ActionContext")
        if not isinstance(self.permissions, ActionPermissions):
            raise err("Action.permissions must be ActionPermissions")
        if not isinstance(self.reversibility, ActionReversibility):
            raise err("Action.reversibility must be ActionReversibility")
        parameters = validate_json_mapping(
            "Action.parameters", self.parameters, max_bytes=MAX_PARAMETERS_BYTES, error_type=err
        )
        object.__setattr__(self, "parameters", MappingProxyType(parameters))
        object.__setattr__(
            self, "requested_at",
            parse_timestamp(self.requested_at, name="Action.requested_at", error_type=err),
        )
        validate_non_empty_string("Action.source", self.source, err)
        metadata = validate_json_mapping(
            "Action.metadata", self.metadata, max_bytes=MAX_METADATA_BYTES, error_type=err
        )
        object.__setattr__(self, "metadata", MappingProxyType(metadata))

    # -- Engine compatibility -------------------------------------------------

    def to_engine_action(self) -> EngineAction:
        """Project this canonical Action into the Phase 0 engine's Action.

        Lossless for every field the engine reads: context, permissions, and
        reversibility are passed through UNCHANGED (same objects — not
        recreated), so nothing the decision/risk/blast-radius engines depend
        on can drift between the canonical and engine representations.
        """
        return EngineAction(
            id=UUID(self.action_id),
            timestamp=self.requested_at,
            agent_id=self.actor.actor_id,
            action_type=self.action_type.value,
            execution_scope=self.execution_scope.value,
            target_system=self.target.provider,
            target_resource=self.target.resource_id,
            context=self.context,
            permissions=self.permissions,
            reversibility=self.reversibility,
            payload=dict(self.parameters),
        )

    @classmethod
    # pylint: disable=too-many-arguments
    def from_engine_action(
        cls,
        engine_action: EngineAction,
        *,
        actor: ActorRef,
        source: str,
        target: TargetRef | None = None,
        project_id: str | None = None,
        session_id: str | None = None,
        run_id: str | None = None,
        initiated_by: ActionOrigin | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> Action:
        """Wrap an existing Phase 0 engine Action in the canonical envelope.

        Preserves the engine action's own id/timestamp/context/permissions/
        reversibility exactly (round-trips losslessly with to_engine_action()
        given the same enrichment fields back). ``target`` defaults to a
        TargetRef built from the engine action's target_system/target_resource
        with resource_type="resource" when the caller does not have a more
        specific resource type available.
        """
        if not isinstance(engine_action, EngineAction):
            raise ActionEnvelopeValidationError(
                f"engine_action must be an engine Action, got {type(engine_action).__name__!r}"
            )
        resolved_target = target or TargetRef(
            resource_type="resource",
            resource_id=engine_action.target_resource,
            provider=engine_action.target_system,
        )
        return cls(
            action_id=str(engine_action.id),
            project_id=project_id,
            session_id=session_id,
            run_id=run_id,
            # Server-side only: the Phase 0 engine action cannot carry this, so
            # the enrichment site is the sole place it can be set.
            initiated_by=initiated_by,
            actor=actor,
            action_type=ActionType(engine_action.action_type),
            target=resolved_target,
            execution_scope=ExecutionScope(engine_action.execution_scope),
            context=engine_action.context,
            permissions=engine_action.permissions,
            reversibility=engine_action.reversibility,
            parameters=dict(engine_action.payload),
            requested_at=engine_action.timestamp,
            source=source,
            metadata=dict(metadata) if metadata is not None else {},
        )

    # -- Serialization ---------------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        return {
            "action_id": self.action_id,
            "schema_version": self.schema_version,
            "project_id": self.project_id,
            "session_id": self.session_id,
            "run_id": self.run_id,
            "initiated_by": self.initiated_by.value if self.initiated_by else None,
            "actor": self.actor.to_dict(),
            "action_type": self.action_type.value,
            "target": self.target.to_dict(),
            "execution_scope": self.execution_scope.value,
            "context": {
                "goal": self.context.goal,
                "plan": self.context.plan,
                "environment": self.context.environment,
            },
            "permissions": {
                "roles": list(self.permissions.roles),
                "can_override": self.permissions.can_override,
                "requires_approval": self.permissions.requires_approval,
            },
            "reversibility": {
                "is_reversible": self.reversibility.is_reversible,
                "difficulty": self.reversibility.difficulty,
                "time_estimate": self.reversibility.time_estimate,
            },
            "parameters": dict(self.parameters),
            "requested_at": format_utc(self.requested_at),
            "source": self.source,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Action:
        if not isinstance(data, dict):
            raise ActionEnvelopeValidationError("Action data must be a dictionary")
        unknown = sorted(set(data) - _ACTION_FIELDS)
        if unknown:
            raise ActionEnvelopeValidationError(f"Unknown Action field(s): {', '.join(unknown)}")
        required = _ACTION_FIELDS - {
            "action_id", "schema_version", "project_id", "session_id", "run_id",
            "initiated_by", "metadata",
        }
        missing = sorted(required - set(data))
        if missing:
            raise ActionEnvelopeValidationError(
                f"Action data is missing required field(s): {', '.join(missing)}"
            )
        try:
            action_type = ActionType(data["action_type"])
            execution_scope = ExecutionScope(data["execution_scope"])
        except ValueError as exc:
            raise ActionEnvelopeValidationError(str(exc)) from exc
        return cls(
            action_id=data.get("action_id", new_id()),
            schema_version=data.get("schema_version", CURRENT_SCHEMA_VERSION),
            project_id=data.get("project_id"),
            session_id=data.get("session_id"),
            run_id=data.get("run_id"),
            initiated_by=data.get("initiated_by"),
            actor=ActorRef.from_dict(data["actor"]),
            action_type=action_type,
            target=TargetRef.from_dict(data["target"]),
            execution_scope=execution_scope,
            context=ActionContext.from_dict(data["context"]),
            permissions=ActionPermissions.from_dict(data["permissions"]),
            reversibility=ActionReversibility.from_dict(data["reversibility"]),
            parameters=data["parameters"],
            requested_at=data["requested_at"],
            source=data["source"],
            metadata=data.get("metadata") or {},
        )


def _validate_action_id(value: Any) -> str:
    return validate_id("Action.action_id", value, ActionEnvelopeValidationError)


# dataclasses.fields is imported for use by the schema-drift test suite,
# which introspects Action's declared field names against schemas/v1/action.schema.json.
ACTION_DATACLASS_FIELDS: tuple[str, ...] = tuple(f.name for f in fields(Action))
