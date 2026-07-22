"""Backward-compatibility tests (Phase 1 brief Part 7.5): every existing
Phase 0 Action payload must either validate directly against the frozen
engine schema, or pass through the explicit, tested
Action.from_engine_action() adapter — never be silently reinterpreted.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.factories import make_action
from tests.factories_domain_model import make_actor
from voscus.domain_model.action import Action, ActorRef, TargetRef
from voscus.domain_model.enums import ActorType
from voscus.engine.action_schema import Action as EngineAction
from voscus.engine.action_schema import build_action_from_agent_input, validate_action_dict


def test_phase0_example_action_json_still_validates_against_frozen_engine_schema():
    """schemas/action.schema.json and engine.action_schema.Action are
    untouched by this task — the Phase 0 example payload must still
    construct a valid engine Action exactly as before."""
    data = json.loads(Path("examples/action.json").read_text(encoding="utf-8"))
    action = build_action_from_agent_input(data)
    assert action.agent_id == "agent-1"
    assert action.action_type == "code_write"


def test_phase0_engine_action_wraps_losslessly_into_canonical_envelope():
    engine_action = make_action()
    wrapped = Action.from_engine_action(
        engine_action,
        actor=ActorRef(actor_type=ActorType.AGENT, actor_id=engine_action.agent_id),
        source="test-agent",
        target=TargetRef(
            resource_type="resource", resource_id=engine_action.target_resource, provider=engine_action.target_system
        ),
    )
    assert wrapped.action_id == str(engine_action.id)
    assert wrapped.context == engine_action.context
    assert wrapped.permissions == engine_action.permissions
    assert wrapped.reversibility == engine_action.reversibility
    assert dict(wrapped.parameters) == dict(engine_action.payload)

    # Unwrapping must reproduce the exact original engine Action.
    unwrapped = wrapped.to_engine_action()
    assert unwrapped.id == engine_action.id
    assert unwrapped.timestamp == engine_action.timestamp
    assert unwrapped.agent_id == engine_action.agent_id
    assert unwrapped.action_type == engine_action.action_type
    assert unwrapped.execution_scope == engine_action.execution_scope
    assert unwrapped.target_system == engine_action.target_system
    assert unwrapped.target_resource == engine_action.target_resource
    assert unwrapped.context == engine_action.context
    assert unwrapped.permissions == engine_action.permissions
    assert unwrapped.reversibility == engine_action.reversibility
    assert dict(unwrapped.payload) == dict(engine_action.payload)


@pytest.mark.parametrize(
    "action_type", ["code_write", "config_change", "data_access", "data_mutate", "permission_grant", "governance_decision"]
)
def test_every_phase0_action_type_wraps_and_unwraps(action_type):
    engine_action = make_action(action_type=action_type)
    wrapped = Action.from_engine_action(engine_action, actor=make_actor(), source="test")
    assert wrapped.action_type.value == action_type
    assert wrapped.to_engine_action().action_type == action_type


def test_legacy_action_dict_without_phase1_fields_is_never_silently_reinterpreted():
    """A raw Phase 0 action dict (no action_id/project_id/actor/... fields)
    is not a valid canonical Action — Action.from_dict() must reject it
    outright rather than guessing values for the missing envelope fields."""
    legacy_dict = json.loads(Path("examples/action.json").read_text(encoding="utf-8"))
    from voscus.domain_model.action import ActionEnvelopeValidationError

    with pytest.raises(ActionEnvelopeValidationError):
        Action.from_dict(legacy_dict)

    # The correct, explicit path is validate as a Phase 0 action, then adapt.
    validate_action_dict({**legacy_dict, "id": "11111111-1111-4111-8111-111111111111", "timestamp": "2026-01-01T00:00:00+00:00"})
    engine_action = EngineAction.from_dict(
        {**legacy_dict, "id": "11111111-1111-4111-8111-111111111111", "timestamp": "2026-01-01T00:00:00+00:00"}
    )
    wrapped = Action.from_engine_action(engine_action, actor=make_actor(), source="legacy-import")
    assert wrapped.parameters == engine_action.payload
