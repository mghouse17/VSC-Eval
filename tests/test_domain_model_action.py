"""Model validation tests for the canonical Action envelope, including
engine-compatibility round trips (Part 7.1 + the Action-specific engine
compatibility requirement)."""

from __future__ import annotations

import pytest

from tests.factories_domain_model import make_actor, make_canonical_action, make_target
from voscus.domain_model.action import Action, ActionEnvelopeValidationError, ActorRef, TargetRef
from voscus.domain_model.common import MAX_METADATA_BYTES, MAX_PARAMETERS_BYTES
from voscus.domain_model.enums import ActionType, ActorType, ExecutionScope
from voscus.engine.action_schema import (
    Action as EngineAction,
)
from voscus.engine.action_schema import (
    ActionContext,
    ActionPermissions,
    ActionReversibility,
)


def test_minimum_valid_record():
    a = make_canonical_action()
    assert a.schema_version == "1.0"
    assert a.project_id is None


def test_full_valid_record():
    a = make_canonical_action(
        project_id=None, session_id=None, run_id=None,
        parameters={"diff": "..."}, metadata={"k": "v"},
        actor=make_actor(agent_name="claude-code", agent_version="5.0", principal="user@example.com"),
        target=make_target(scope="main"),
    )
    assert a.actor.agent_name == "claude-code"
    assert a.target.scope == "main"


def test_actor_none_rejected():
    with pytest.raises(ActionEnvelopeValidationError):
        make_canonical_action(actor=None)


@pytest.mark.parametrize("bad_id", ["", "not-a-uuid", 123])
def test_invalid_identifier_rejected(bad_id):
    with pytest.raises(ActionEnvelopeValidationError):
        make_canonical_action(action_id=bad_id)


def test_invalid_action_type_enum_rejected():
    with pytest.raises(ActionEnvelopeValidationError):
        make_canonical_action(action_type="not_a_type")


def test_invalid_execution_scope_enum_rejected():
    with pytest.raises(ActionEnvelopeValidationError):
        make_canonical_action(execution_scope="not_a_scope")


def test_string_enum_values_are_coerced():
    a = make_canonical_action(action_type="code_write", execution_scope="repository")
    assert a.action_type is ActionType.CODE_WRITE
    assert a.execution_scope is ExecutionScope.REPOSITORY


def test_invalid_timestamp_rejected():
    with pytest.raises(ActionEnvelopeValidationError):
        make_canonical_action(requested_at="not-a-timestamp")


def test_unexpected_field_rejected_in_from_dict():
    data = make_canonical_action().to_dict()
    data["unexpected_field"] = "boom"
    with pytest.raises(ActionEnvelopeValidationError):
        Action.from_dict(data)


def test_invalid_parameters_rejected():
    with pytest.raises(ActionEnvelopeValidationError):
        make_canonical_action(parameters="not-a-dict")


def test_parameters_size_limit_enforced():
    with pytest.raises(ActionEnvelopeValidationError):
        make_canonical_action(parameters={"blob": "x" * (MAX_PARAMETERS_BYTES + 1)})


def test_metadata_size_limit_enforced():
    with pytest.raises(ActionEnvelopeValidationError):
        make_canonical_action(metadata={"blob": "x" * (MAX_METADATA_BYTES + 1)})


def test_actor_unknown_field_rejected():
    with pytest.raises(ActionEnvelopeValidationError):
        ActorRef.from_dict({"actor_type": "agent", "actor_id": "a", "bogus": True})


def test_target_missing_field_rejected():
    with pytest.raises(ActionEnvelopeValidationError):
        TargetRef.from_dict({"resource_type": "pr", "resource_id": "x"})  # missing provider


def test_serialization_round_trip():
    a = make_canonical_action(parameters={"a": 1}, metadata={"m": 1})
    data = a.to_dict()
    restored = Action.from_dict(data)
    assert restored.to_dict() == data


def test_to_json_from_json_round_trip():
    a = make_canonical_action()
    restored = Action.from_json(a.to_json())
    assert restored.to_dict() == a.to_dict()


def test_schema_version_mismatch_rejected():
    with pytest.raises(ActionEnvelopeValidationError):
        make_canonical_action(schema_version="0.1")


# --- Engine compatibility -----------------------------------------------


def test_to_engine_action_preserves_every_engine_field():
    a = make_canonical_action(
        parameters={"diff": "..."},
        context=ActionContext(goal="Refactor auth", plan="Step 1", environment="production"),
        permissions=ActionPermissions(roles=["engineer"], can_override=True, requires_approval=True),
        reversibility=ActionReversibility(is_reversible=False, difficulty="hard", time_estimate="2 hours"),
    )
    engine_action = a.to_engine_action()
    assert isinstance(engine_action, EngineAction)
    assert str(engine_action.id) == a.action_id
    assert engine_action.timestamp == a.requested_at
    assert engine_action.agent_id == a.actor.actor_id
    assert engine_action.action_type == a.action_type.value
    assert engine_action.execution_scope == a.execution_scope.value
    assert engine_action.target_system == a.target.provider
    assert engine_action.target_resource == a.target.resource_id
    assert engine_action.context is a.context
    assert engine_action.permissions is a.permissions
    assert engine_action.reversibility is a.reversibility
    assert dict(engine_action.payload) == dict(a.parameters)


def test_from_engine_action_round_trip():
    engine_action = EngineAction(
        agent_id="agent-42",
        action_type="permission_grant",
        execution_scope="production",
        target_system="cloud",
        target_resource="arn:aws:iam::123",
        context=ActionContext(goal="Grant access", plan=None, environment="production"),
        permissions=ActionPermissions(roles=["admin"], can_override=False, requires_approval=True),
        reversibility=ActionReversibility(is_reversible=True, difficulty="easy", time_estimate=None),
        payload={"new_scopes": ["admin"]},
    )
    wrapped = Action.from_engine_action(
        engine_action,
        actor=ActorRef(actor_type=ActorType.AGENT, actor_id="agent-42"),
        source="cloud-connector",
    )
    assert wrapped.action_id == str(engine_action.id)
    assert wrapped.actor.actor_id == "agent-42"
    assert wrapped.target.resource_id == "arn:aws:iam::123"
    assert wrapped.target.provider == "cloud"
    assert wrapped.parameters == {"new_scopes": ["admin"]}

    # Round trip back to an engine Action must be lossless for every engine-read field.
    back = wrapped.to_engine_action()
    assert back.id == engine_action.id
    assert back.timestamp == engine_action.timestamp
    assert back.agent_id == engine_action.agent_id
    assert back.action_type == engine_action.action_type
    assert back.execution_scope == engine_action.execution_scope
    assert back.target_system == engine_action.target_system
    assert back.target_resource == engine_action.target_resource
    assert back.context == engine_action.context
    assert back.permissions == engine_action.permissions
    assert back.reversibility == engine_action.reversibility
    assert dict(back.payload) == dict(engine_action.payload)


def test_from_engine_action_rejects_non_engine_action():
    with pytest.raises(ActionEnvelopeValidationError):
        Action.from_engine_action({"not": "an action"}, actor=make_actor(), source="x")
