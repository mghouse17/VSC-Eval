"""Tests for the universal Voscus action schema."""

import json
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from jsonschema import Draft202012Validator, FormatChecker

from voscus.engine.action_schema import (
    ACTION_FIELDS,
    ALLOWED_REVERSIBILITY_DIFFICULTIES,
    Action,
    ActionContext,
    ActionPermissions,
    ActionReversibility,
    ActionValidationError,
    CONTEXT_FIELDS,
    PERMISSIONS_FIELDS,
    REVERSIBILITY_FIELDS,
    build_action_from_agent_input,
    validate_action_dict,
)
from voscus.engine.types import (
    ALLOWED_ACTION_TYPES,
    ALLOWED_EXECUTION_SCOPES,
    ReversibilityDifficulty,
)

ACTION_SCHEMA_PATH = Path("schemas/action.schema.json")


def _make_action(**overrides):
    """Create a valid action with optional field overrides."""
    action_data = {
        "agent_id": "agent-123",
        "action_type": "code_write",
        "execution_scope": "repository",
        "target_system": "github",
        "target_resource": "repo:voscus-core/pull/42",
        "context": ActionContext(
            goal="Merge approved infrastructure changes",
            plan="Validate checks before merge",
            environment="staging",
        ),
        "permissions": ActionPermissions(
            roles=["engineer", "maintainer"],
            can_override=False,
            requires_approval=True,
        ),
        "reversibility": ActionReversibility(
            is_reversible=True,
            difficulty="medium",
            time_estimate="10 minutes",
        ),
        "payload": {"merge_method": "squash"},
    }
    action_data.update(overrides)
    return Action(**action_data)


def test_creating_valid_action():
    action_id = uuid4()
    timestamp = datetime(2026, 5, 17, 12, 0, tzinfo=UTC)

    action = _make_action(id=action_id, timestamp=timestamp)

    assert action.id == action_id
    assert action.timestamp == timestamp
    assert action.agent_id == "agent-123"
    assert action.payload == {"merge_method": "squash"}


def test_automatic_uuid_generation():
    action = _make_action()

    assert isinstance(action.id, UUID)


def test_automatic_timestamp_generation():
    action = _make_action()

    assert isinstance(action.timestamp, datetime)
    assert action.timestamp.tzinfo is not None


def test_to_dict_serialization():
    action_id = uuid4()
    timestamp = datetime(2026, 5, 17, 12, 0, tzinfo=UTC)
    action = _make_action(id=action_id, timestamp=timestamp)

    serialized = action.to_dict()

    assert serialized["id"] == str(action_id)
    assert serialized["timestamp"] == timestamp.isoformat()
    assert serialized["context"]["goal"] == "Merge approved infrastructure changes"
    assert serialized["permissions"]["roles"] == ["engineer", "maintainer"]
    assert serialized["reversibility"]["difficulty"] == "medium"


def test_from_dict_deserialization():
    action_id = uuid4()
    timestamp = datetime(2026, 5, 17, 12, 0, tzinfo=UTC)
    data = _make_action(id=action_id, timestamp=timestamp).to_dict()

    action = Action.from_dict(data)

    assert action.id == action_id
    assert action.timestamp == timestamp
    assert isinstance(action.context, ActionContext)
    assert isinstance(action.permissions, ActionPermissions)
    assert isinstance(action.reversibility, ActionReversibility)


def test_missing_required_fields():
    data = _make_action().to_dict()
    del data["agent_id"]

    with pytest.raises(ActionValidationError, match="agent_id"):
        Action.from_dict(data)


def test_invalid_payload_type():
    with pytest.raises(ActionValidationError, match="payload must be a dictionary"):
        _make_action(payload=["not", "a", "dict"])


def test_nested_context_permissions_reversibility_parsing():
    data = _make_action().to_dict()

    action = Action.from_dict(data)

    assert action.context == ActionContext(
        goal="Merge approved infrastructure changes",
        plan="Validate checks before merge",
        environment="staging",
    )
    assert action.permissions == ActionPermissions(
        roles=["engineer", "maintainer"],
        can_override=False,
        requires_approval=True,
    )
    assert action.reversibility == ActionReversibility(
        is_reversible=True,
        difficulty="medium",
        time_estimate="10 minutes",
    )


def test_valid_action_passes_validation():
    action = _make_action()

    action.validate()


def test_empty_agent_id_fails():
    with pytest.raises(ActionValidationError, match="agent_id must be a non-empty string"):
        _make_action(agent_id=" ")


def test_invalid_reversibility_difficulty_fails():
    with pytest.raises(ActionValidationError, match="reversibility.difficulty"):
        _make_action(
            reversibility=ActionReversibility(
                is_reversible=True,
                difficulty="simple",
                time_estimate=None,
            )
        )


def test_permissions_roles_containing_non_string_fails():
    with pytest.raises(ActionValidationError, match="permissions.roles"):
        _make_action(
            permissions=ActionPermissions(
                roles=["engineer", 42],
                can_override=False,
                requires_approval=True,
            )
        )


def test_missing_context_goal_fails():
    data = _make_action().to_dict()
    del data["context"]["goal"]

    with pytest.raises(ActionValidationError, match="context.*goal"):
        Action.from_dict(data)


def test_from_dict_rejects_unknown_root_fields():
    data = _make_action().to_dict()
    data["unexpected"] = True

    with pytest.raises(ActionValidationError, match="Unknown action field"):
        Action.from_dict(data)


def test_from_dict_rejects_unknown_nested_fields():
    data = _make_action().to_dict()
    data["context"]["unexpected"] = True

    with pytest.raises(ActionValidationError, match="Unknown context field"):
        Action.from_dict(data)


def test_validate_action_dict_accepts_valid_raw_dictionary():
    data = _make_action().to_dict()

    validate_action_dict(data)


def test_validate_action_dict_rejects_invalid_raw_dictionary():
    data = _make_action().to_dict()
    data["payload"] = "not a dictionary"

    with pytest.raises(ActionValidationError, match="payload must be a dictionary"):
        validate_action_dict(data)


def test_json_schema_file_exists_and_contains_required_properties(action_schema):
    assert action_schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert action_schema["additionalProperties"] is False
    assert set(action_schema["required"]) == {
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
    assert action_schema["properties"]["reversibility"]["properties"]["difficulty"]["enum"] == [
        "easy",
        "medium",
        "hard",
        "irreversible",
    ]
    assert action_schema["properties"]["payload"]["additionalProperties"] is True


def test_json_schema_validates_valid_serialized_action(action_schema):
    validator = Draft202012Validator(action_schema, format_checker=FormatChecker())

    errors = list(validator.iter_errors(_make_action().to_dict()))

    assert errors == []


@pytest.mark.parametrize(
    ("mutate", "expected_path"),
    [
        (lambda data: data.update({"agent_id": " "}), ["agent_id"]),
        (lambda data: data.update({"id": "not-a-uuid"}), ["id"]),
        (
            lambda data: data["reversibility"].update({"difficulty": "simple"}),
            ["reversibility", "difficulty"],
        ),
        (lambda data: data.update({"unexpected": True}), []),
        (lambda data: data["context"].update({"unexpected": True}), ["context"]),
        (lambda data: data.update({"payload": []}), ["payload"]),
    ],
)
def test_json_schema_rejects_invalid_serialized_actions(action_schema, mutate, expected_path):
    validator = Draft202012Validator(action_schema, format_checker=FormatChecker())
    data = _make_action().to_dict()
    mutate(data)

    errors = list(validator.iter_errors(data))

    assert errors
    assert list(errors[0].path) == expected_path


@pytest.mark.parametrize(
    ("field_name", "value", "message"),
    [
        ("id", "not-a-uuid", "id must be a valid UUID string"),
        ("timestamp", "not-a-timestamp", "timestamp must be an ISO 8601 datetime string"),
    ],
)
def test_from_dict_rejects_invalid_identity_strings(field_name, value, message):
    data = _make_action().to_dict()
    data[field_name] = value

    with pytest.raises(ActionValidationError, match=message):
        Action.from_dict(data)


@pytest.mark.parametrize("missing_field", ["id", "timestamp"])
def test_validate_action_dict_requires_serialized_identity_fields(missing_field):
    data = _make_action().to_dict()
    del data[missing_field]

    with pytest.raises(ActionValidationError, match=missing_field):
        validate_action_dict(data)


@pytest.mark.parametrize(
    ("section", "field_name", "message"),
    [
        ("permissions", "roles", "permissions.*roles"),
        ("permissions", "can_override", "permissions.*can_override"),
        ("permissions", "requires_approval", "permissions.*requires_approval"),
        ("reversibility", "is_reversible", "reversibility.*is_reversible"),
        ("reversibility", "difficulty", "reversibility.*difficulty"),
    ],
)
def test_from_dict_rejects_missing_nested_required_fields(section, field_name, message):
    data = _make_action().to_dict()
    del data[section][field_name]

    with pytest.raises(ActionValidationError, match=message):
        Action.from_dict(data)


@pytest.mark.parametrize("section", ["permissions", "reversibility"])
def test_from_dict_rejects_unknown_permissions_and_reversibility_fields(section):
    data = _make_action().to_dict()
    data[section]["unexpected"] = True

    with pytest.raises(ActionValidationError, match=f"Unknown {section} field"):
        Action.from_dict(data)


@pytest.mark.parametrize(
    ("section", "field_name"),
    [
        ("permissions", "can_override"),
        ("permissions", "requires_approval"),
        ("reversibility", "is_reversible"),
    ],
)
def test_from_dict_rejects_boolean_fields_as_strings(section, field_name):
    data = _make_action().to_dict()
    data[section][field_name] = "false"

    with pytest.raises(ActionValidationError, match=field_name):
        Action.from_dict(data)


def test_from_dict_rejects_time_estimate_as_non_string():
    data = _make_action().to_dict()
    data["reversibility"]["time_estimate"] = 15

    with pytest.raises(ActionValidationError, match="time_estimate"):
        Action.from_dict(data)


@pytest.mark.parametrize(
    ("factory", "message"),
    [
        (
            lambda: ActionContext(goal="", plan=None, environment="staging"),
            "context.goal",
        ),
        (
            lambda: ActionPermissions(
                roles=["engineer", 42],
                can_override=False,
                requires_approval=True,
            ),
            "permissions.roles",
        ),
        (
            lambda: ActionReversibility(
                is_reversible=True,
                difficulty="simple",
                time_estimate=None,
            ),
            "reversibility.difficulty",
        ),
    ],
)
def test_nested_dataclasses_reject_invalid_direct_construction(factory, message):
    with pytest.raises(ActionValidationError, match=message):
        factory()


def test_python_schema_constants_match_json_schema_contract(action_schema):
    assert ACTION_FIELDS == set(action_schema["properties"])
    assert CONTEXT_FIELDS == set(action_schema["properties"]["context"]["properties"])
    assert PERMISSIONS_FIELDS == set(action_schema["properties"]["permissions"]["properties"])
    assert REVERSIBILITY_FIELDS == set(action_schema["properties"]["reversibility"]["properties"])
    assert ALLOWED_REVERSIBILITY_DIFFICULTIES == set(
        action_schema["properties"]["reversibility"]["properties"]["difficulty"]["enum"]
    )
    assert ALLOWED_ACTION_TYPES == set(action_schema["properties"]["action_type"]["enum"])
    assert ALLOWED_EXECUTION_SCOPES == set(action_schema["properties"]["execution_scope"]["enum"])
    assert ALLOWED_REVERSIBILITY_DIFFICULTIES == {t.value for t in ReversibilityDifficulty}


# ---------------------------------------------------------------------------
# build_action_from_agent_input — server owns action.id (F-09)
# ---------------------------------------------------------------------------


def test_build_action_from_agent_input_ignores_agent_supplied_id():
    """The agent-supplied id is dropped; the server assigns a fresh UUID."""
    agent_id_value = UUID("11111111-1111-4111-8111-111111111111")
    data = _make_action(id=agent_id_value).to_dict()
    assert data["id"] == str(agent_id_value)  # present in the input

    action = build_action_from_agent_input(data)

    assert isinstance(action.id, UUID)
    assert action.id != agent_id_value  # server-assigned, not the agent's


def test_build_action_from_agent_input_preserves_other_fields():
    """Everything except id is preserved, including the advisory timestamp."""
    timestamp = datetime(2026, 5, 17, 12, 0, tzinfo=UTC)
    data = _make_action(timestamp=timestamp).to_dict()

    action = build_action_from_agent_input(data)

    assert action.agent_id == "agent-123"
    assert action.action_type == "code_write"
    assert action.timestamp == timestamp  # agent-declared time kept as advisory
    assert action.payload == {"merge_method": "squash"}


def test_build_action_from_agent_input_without_id_still_works():
    data = _make_action().to_dict()
    del data["id"]
    action = build_action_from_agent_input(data)
    assert isinstance(action.id, UUID)


def test_build_action_from_agent_input_two_calls_get_distinct_ids():
    """The same agent input never yields a colliding server id (no replay 500)."""
    data = _make_action(id=UUID("11111111-1111-4111-8111-111111111111")).to_dict()
    first = build_action_from_agent_input(data)
    second = build_action_from_agent_input(data)
    assert first.id != second.id


def test_build_action_from_agent_input_rejects_invalid_action():
    with pytest.raises(ActionValidationError):
        build_action_from_agent_input({"not": "an action"})
