"""Tests for environment normalization at the ActionContext schema boundary.

Verifies that:
  - normalize_environment() maps aliases and strips whitespace
  - Unrecognised environments return "unknown", never raise
  - ActionContext.from_dict() normalizes before construction
  - ActionContext direct construction accepts only canonical values
"""

from __future__ import annotations

import pytest

from voscus.engine.action_schema import (
    ALLOWED_ENVIRONMENTS,
    ENVIRONMENT_ALIASES,
    Action,
    ActionContext,
    ActionValidationError,
    normalize_environment,
)
from tests.factories import make_action


# ---------------------------------------------------------------------------
# normalize_environment() unit tests
# ---------------------------------------------------------------------------


def test_normalize_environment_strips_leading_whitespace():
    assert normalize_environment(" production") == "production"


def test_normalize_environment_strips_trailing_whitespace():
    assert normalize_environment("production ") == "production"


def test_normalize_environment_strips_both_sides():
    assert normalize_environment("  staging  ") == "staging"


def test_normalize_environment_lowercases_prod():
    assert normalize_environment("PROD") == "production"


def test_normalize_environment_lowercases_production():
    assert normalize_environment("PRODUCTION") == "production"


def test_normalize_environment_prod_alias():
    assert normalize_environment("prod") == "production"


def test_normalize_environment_prod_trailing_whitespace():
    assert normalize_environment("prod ") == "production"


def test_normalize_environment_prod_leading_whitespace():
    assert normalize_environment(" prod") == "production"


def test_normalize_environment_dev_alias():
    assert normalize_environment("dev") == "development"


def test_normalize_environment_dev_uppercase():
    assert normalize_environment("DEV") == "development"


def test_normalize_environment_testing_alias():
    assert normalize_environment("testing") == "test"


def test_normalize_environment_staging_canonical():
    assert normalize_environment("staging") == "staging"


def test_normalize_environment_stage_alias():
    assert normalize_environment("stage") == "staging"


def test_normalize_environment_development_canonical():
    assert normalize_environment("development") == "development"


def test_normalize_environment_test_canonical():
    assert normalize_environment("test") == "test"


def test_normalize_environment_production_canonical():
    assert normalize_environment("production") == "production"


def test_normalize_environment_unknown_returns_unknown():
    assert normalize_environment("moonbase") == "unknown"


def test_normalize_environment_empty_string_returns_unknown():
    assert normalize_environment("") == "unknown"


def test_normalize_environment_whitespace_only_returns_unknown():
    assert normalize_environment("   ") == "unknown"


def test_normalize_environment_never_raises_for_any_string():
    """Normalization must never raise — unrecognised → 'unknown'."""
    for value in ["???", "cloud", "local", "TESTING", "Prod", "STAGING", "Dev"]:
        result = normalize_environment(value)
        assert result in ALLOWED_ENVIRONMENTS


# ---------------------------------------------------------------------------
# ALLOWED_ENVIRONMENTS and ENVIRONMENT_ALIASES structure
# ---------------------------------------------------------------------------


def test_allowed_environments_contains_unknown():
    assert "unknown" in ALLOWED_ENVIRONMENTS


def test_allowed_environments_contains_all_canonical_values():
    assert {"production", "staging", "development", "test"} <= ALLOWED_ENVIRONMENTS


def test_environment_aliases_all_map_to_allowed():
    for alias, canonical in ENVIRONMENT_ALIASES.items():
        assert canonical in ALLOWED_ENVIRONMENTS, f"alias {alias!r} → {canonical!r} not in ALLOWED_ENVIRONMENTS"


# ---------------------------------------------------------------------------
# ActionContext.from_dict() — normalization fires at schema boundary
# ---------------------------------------------------------------------------


def test_action_from_dict_normalizes_prod_to_production():
    action_dict = make_action().to_dict()
    action_dict["context"]["environment"] = "prod"
    action = Action.from_dict(action_dict)
    assert action.context.environment == "production"


def test_action_from_dict_normalizes_whitespace_production():
    action_dict = make_action().to_dict()
    action_dict["context"]["environment"] = " production"
    action = Action.from_dict(action_dict)
    assert action.context.environment == "production"


def test_action_from_dict_normalizes_uppercase_prod():
    action_dict = make_action().to_dict()
    action_dict["context"]["environment"] = "PROD"
    action = Action.from_dict(action_dict)
    assert action.context.environment == "production"


def test_action_from_dict_normalizes_dev_alias():
    action_dict = make_action().to_dict()
    action_dict["context"]["environment"] = "dev"
    action = Action.from_dict(action_dict)
    assert action.context.environment == "development"


def test_action_from_dict_normalizes_testing_alias():
    action_dict = make_action().to_dict()
    action_dict["context"]["environment"] = "testing"
    action = Action.from_dict(action_dict)
    assert action.context.environment == "test"


def test_action_from_dict_normalizes_unknown_to_unknown():
    action_dict = make_action().to_dict()
    action_dict["context"]["environment"] = "moonbase"
    action = Action.from_dict(action_dict)
    assert action.context.environment == "unknown"


def test_action_from_dict_stage_alias():
    action_dict = make_action().to_dict()
    action_dict["context"]["environment"] = "stage"
    action = Action.from_dict(action_dict)
    assert action.context.environment == "staging"


# ---------------------------------------------------------------------------
# ActionContext direct construction — canonical values only
# ---------------------------------------------------------------------------


def test_action_context_direct_construction_allows_production():
    ctx = ActionContext(goal="Test", plan=None, environment="production")
    assert ctx.environment == "production"


def test_action_context_direct_construction_allows_staging():
    ctx = ActionContext(goal="Test", plan=None, environment="staging")
    assert ctx.environment == "staging"


def test_action_context_direct_construction_allows_development():
    ctx = ActionContext(goal="Test", plan=None, environment="development")
    assert ctx.environment == "development"


def test_action_context_direct_construction_allows_test():
    ctx = ActionContext(goal="Test", plan=None, environment="test")
    assert ctx.environment == "test"


def test_action_context_direct_construction_allows_unknown():
    ctx = ActionContext(goal="Test", plan=None, environment="unknown")
    assert ctx.environment == "unknown"


def test_action_context_direct_construction_rejects_prod_alias():
    """Direct construction bypasses normalization; 'prod' is not canonical."""
    with pytest.raises(ActionValidationError, match="context.environment"):
        ActionContext(goal="Test", plan=None, environment="prod")


def test_action_context_direct_construction_rejects_dev_alias():
    with pytest.raises(ActionValidationError, match="context.environment"):
        ActionContext(goal="Test", plan=None, environment="dev")


def test_action_context_direct_construction_rejects_uppercase():
    with pytest.raises(ActionValidationError, match="context.environment"):
        ActionContext(goal="Test", plan=None, environment="Production")


def test_action_context_direct_construction_rejects_unknown_string():
    with pytest.raises(ActionValidationError, match="context.environment"):
        ActionContext(goal="Test", plan=None, environment="moonbase")
