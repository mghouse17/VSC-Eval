"""Tests for ActionType, ExecutionScope, ReversibilityDifficulty, and helper functions."""

import pytest

from src.voscus.engine.action_schema import (
    ALLOWED_ACTION_TYPES,
    ALLOWED_EXECUTION_SCOPES,
    Action,
    ActionContext,
    ActionPermissions,
    ActionReversibility,
    ActionType,
    ActionValidationError,
    ExecutionScope,
    is_valid_action_type,
    is_valid_execution_scope,
    normalize_action_type,
    normalize_execution_scope,
)
from src.voscus.engine.domain_mappings import map_domain_action_to_action_type


def _make_action(**overrides):
    """Return a valid Action with optional field overrides."""
    defaults = {
        "agent_id": "test-agent",
        "action_type": "code_write",
        "execution_scope": "repository",
        "target_system": "github",
        "target_resource": "repo:org/project",
        "context": ActionContext(goal="Test goal", plan=None, environment="staging"),
        "permissions": ActionPermissions(
            roles=["engineer"], can_override=False, requires_approval=False
        ),
        "reversibility": ActionReversibility(
            is_reversible=True, difficulty="easy", time_estimate=None
        ),
        "payload": {},
    }
    defaults.update(overrides)
    return Action(**defaults)


# ---------------------------------------------------------------------------
# ActionType — valid string acceptance
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "action_type_str",
    [
        "code_write",
        "config_change",
        "data_access",
        "data_mutate",
        "permission_grant",
        "governance_decision",
    ],
)
def test_action_accepts_valid_action_type_string(action_type_str):
    action = _make_action(action_type=action_type_str)

    assert action.action_type == action_type_str


# ---------------------------------------------------------------------------
# ActionType — enum acceptance
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("action_type_enum", list(ActionType))
def test_action_accepts_action_type_enum(action_type_enum):
    action = _make_action(action_type=action_type_enum)

    assert action.action_type == action_type_enum.value


# ---------------------------------------------------------------------------
# ActionType — invalid rejection
# ---------------------------------------------------------------------------


def test_invalid_action_type_string_raises():
    with pytest.raises(ActionValidationError, match="action_type must be one of"):
        _make_action(action_type="merge_pr")


def test_invalid_action_type_empty_string_raises():
    with pytest.raises(ActionValidationError, match="action_type must be one of"):
        _make_action(action_type="")


# ---------------------------------------------------------------------------
# ExecutionScope — valid string acceptance
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "scope_str",
    [
        "local",
        "repository",
        "tenant",
        "production",
        "organization",
        "global",
    ],
)
def test_action_accepts_valid_execution_scope_string(scope_str):
    action = _make_action(execution_scope=scope_str)

    assert action.execution_scope == scope_str


# ---------------------------------------------------------------------------
# ExecutionScope — enum acceptance
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("scope_enum", list(ExecutionScope))
def test_action_accepts_execution_scope_enum(scope_enum):
    action = _make_action(execution_scope=scope_enum)

    assert action.execution_scope == scope_enum.value


# ---------------------------------------------------------------------------
# ExecutionScope — invalid rejection
# ---------------------------------------------------------------------------


def test_invalid_execution_scope_string_raises():
    with pytest.raises(ActionValidationError, match="execution_scope must be one of"):
        _make_action(execution_scope="worldwide")


def test_invalid_execution_scope_empty_string_raises():
    with pytest.raises(ActionValidationError, match="execution_scope must be one of"):
        _make_action(execution_scope="")


# ---------------------------------------------------------------------------
# is_valid_action_type
# ---------------------------------------------------------------------------


def test_is_valid_action_type_returns_true_for_valid_string():
    assert is_valid_action_type("data_mutate") is True


def test_is_valid_action_type_returns_true_for_enum():
    assert is_valid_action_type(ActionType.PERMISSION_GRANT) is True


def test_is_valid_action_type_returns_false_for_invalid_string():
    assert is_valid_action_type("approve_loan") is False


def test_is_valid_action_type_returns_false_for_non_string():
    assert is_valid_action_type(42) is False  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# normalize_action_type
# ---------------------------------------------------------------------------


def test_normalize_action_type_returns_string_for_enum():
    result = normalize_action_type(ActionType.CODE_WRITE)

    assert result == "code_write"
    assert isinstance(result, str)


def test_normalize_action_type_returns_string_for_valid_string():
    result = normalize_action_type("governance_decision")

    assert result == "governance_decision"
    assert isinstance(result, str)


def test_normalize_action_type_raises_for_invalid_string():
    with pytest.raises(ActionValidationError, match="action_type must be one of"):
        normalize_action_type("create_pr")


# ---------------------------------------------------------------------------
# is_valid_execution_scope
# ---------------------------------------------------------------------------


def test_is_valid_execution_scope_returns_true_for_valid_string():
    assert is_valid_execution_scope("global") is True


def test_is_valid_execution_scope_returns_true_for_enum():
    assert is_valid_execution_scope(ExecutionScope.ORGANIZATION) is True


def test_is_valid_execution_scope_returns_false_for_invalid_string():
    assert is_valid_execution_scope("worldwide") is False


# ---------------------------------------------------------------------------
# normalize_execution_scope
# ---------------------------------------------------------------------------


def test_normalize_execution_scope_returns_string_for_enum():
    result = normalize_execution_scope(ExecutionScope.PRODUCTION)

    assert result == "production"
    assert isinstance(result, str)


def test_normalize_execution_scope_returns_string_for_valid_string():
    result = normalize_execution_scope("tenant")

    assert result == "tenant"
    assert isinstance(result, str)


def test_normalize_execution_scope_raises_for_invalid_string():
    with pytest.raises(ActionValidationError, match="execution_scope must be one of"):
        normalize_execution_scope("cluster")


# ---------------------------------------------------------------------------
# Serialization — to_dict / from_dict
# ---------------------------------------------------------------------------


def test_to_dict_serializes_action_type_as_plain_string():
    action = _make_action(action_type=ActionType.DATA_ACCESS)

    serialized = action.to_dict()

    assert serialized["action_type"] == "data_access"
    assert type(serialized["action_type"]) is str


def test_to_dict_serializes_execution_scope_as_plain_string():
    action = _make_action(execution_scope=ExecutionScope.GLOBAL)

    serialized = action.to_dict()

    assert serialized["execution_scope"] == "global"
    assert type(serialized["execution_scope"]) is str


def test_from_dict_round_trips_action_type_and_scope():
    original = _make_action(action_type="config_change", execution_scope="production")
    data = original.to_dict()

    restored = Action.from_dict(data)

    assert restored.action_type == "config_change"
    assert restored.execution_scope == "production"


# ---------------------------------------------------------------------------
# time_estimate validation
# ---------------------------------------------------------------------------


def test_empty_time_estimate_string_is_rejected():
    with pytest.raises(ActionValidationError, match="reversibility.time_estimate"):
        ActionReversibility(is_reversible=True, difficulty="easy", time_estimate="")


def test_whitespace_only_time_estimate_is_rejected():
    with pytest.raises(ActionValidationError, match="reversibility.time_estimate"):
        ActionReversibility(is_reversible=True, difficulty="easy", time_estimate="  ")


# ---------------------------------------------------------------------------
# Domain mapping — known mappings
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("domain", "raw_action", "expected"),
    [
        ("github", "create_pr", ActionType.CODE_WRITE),
        ("github", "merge_pr", ActionType.CODE_WRITE),
        ("github", "modify_workflow", ActionType.CONFIG_CHANGE),
        ("github", "change_branch_protection", ActionType.PERMISSION_GRANT),
        ("banking", "view_customer_record", ActionType.DATA_ACCESS),
        ("banking", "update_customer_record", ActionType.DATA_MUTATE),
        ("banking", "approve_loan", ActionType.GOVERNANCE_DECISION),
        ("banking", "reject_loan", ActionType.GOVERNANCE_DECISION),
        ("cloud", "read_s3_bucket", ActionType.DATA_ACCESS),
        ("cloud", "delete_s3_object", ActionType.DATA_MUTATE),
        ("cloud", "change_iam_policy", ActionType.PERMISSION_GRANT),
        ("cloud", "update_security_group", ActionType.CONFIG_CHANGE),
    ],
)
def test_map_domain_action_to_action_type_known_mappings(domain, raw_action, expected):
    result = map_domain_action_to_action_type(domain, raw_action)

    assert result == expected
    assert isinstance(result, ActionType)


def test_map_domain_action_to_action_type_unknown_domain_raises():
    with pytest.raises(ActionValidationError, match="Unknown domain"):
        map_domain_action_to_action_type("salesforce", "create_opportunity")


def test_map_domain_action_to_action_type_unknown_action_raises():
    with pytest.raises(ActionValidationError, match="Unknown action"):
        map_domain_action_to_action_type("github", "deploy_to_production")


# ---------------------------------------------------------------------------
# Case-insensitivity
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("domain", "raw_action", "expected"),
    [
        ("GitHub", "create_pr", ActionType.CODE_WRITE),
        ("BANKING", "approve_loan", ActionType.GOVERNANCE_DECISION),
        ("Cloud", "read_s3_bucket", ActionType.DATA_ACCESS),
    ],
)
def test_map_domain_is_case_insensitive(domain, raw_action, expected):
    result = map_domain_action_to_action_type(domain, raw_action)

    assert result == expected


@pytest.mark.parametrize(
    ("domain", "raw_action", "expected"),
    [
        ("github", "CREATE_PR", ActionType.CODE_WRITE),
        ("banking", "Approve_Loan", ActionType.GOVERNANCE_DECISION),
        ("cloud", "READ_S3_BUCKET", ActionType.DATA_ACCESS),
    ],
)
def test_map_raw_action_is_case_insensitive(domain, raw_action, expected):
    result = map_domain_action_to_action_type(domain, raw_action)

    assert result == expected


# ---------------------------------------------------------------------------
# Constants match JSON schema
# ---------------------------------------------------------------------------


def test_allowed_action_types_matches_json_schema_enum(action_schema):
    schema_enum = set(action_schema["properties"]["action_type"]["enum"])

    assert ALLOWED_ACTION_TYPES == schema_enum


def test_allowed_execution_scopes_matches_json_schema_enum(action_schema):
    schema_enum = set(action_schema["properties"]["execution_scope"]["enum"])

    assert ALLOWED_EXECUTION_SCOPES == schema_enum
