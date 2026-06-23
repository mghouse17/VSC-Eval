"""Tests for the centralized observation resolver.

Verifies that resolve_environment() and resolve_reversibility() enforce
the correct trust priority: observation > action structural fields.
"""

from __future__ import annotations

import pytest

from tests.factories import make_action
from voscus.engine.action_schema import ActionContext, ActionReversibility
from voscus.engine.connector_observation import ConnectorObservation
from voscus.engine.observation_resolver import resolve_environment, resolve_reversibility


# ---------------------------------------------------------------------------
# resolve_environment()
# ---------------------------------------------------------------------------


def test_resolve_environment_uses_observation_when_present():
    obs = ConnectorObservation(source="test", environment="production")
    action = make_action(context=ActionContext(goal="g", plan=None, environment="staging"))
    assert resolve_environment(action, obs) == "production"


def test_resolve_environment_observation_overrides_context_env():
    """Observation env is authoritative even when context says something different."""
    obs = ConnectorObservation(source="test", environment="production")
    action = make_action(context=ActionContext(goal="g", plan=None, environment="development"))
    assert resolve_environment(action, obs) == "production"


def test_resolve_environment_normalizes_observation_prod_alias():
    """Connector-supplied 'PROD' normalizes to 'production' via normalize_environment()."""
    obs = ConnectorObservation(source="test", environment="PROD")
    action = make_action(context=ActionContext(goal="g", plan=None, environment="staging"))
    assert resolve_environment(action, obs) == "production"


def test_resolve_environment_normalizes_observation_mixed_case():
    obs = ConnectorObservation(source="test", environment="Production")
    action = make_action(context=ActionContext(goal="g", plan=None, environment="staging"))
    assert resolve_environment(action, obs) == "production"


def test_resolve_environment_normalizes_observation_unknown():
    """Connector-supplied unrecognised environment → 'unknown'."""
    obs = ConnectorObservation(source="test", environment="moonbase")
    action = make_action(
        execution_scope="repository",
        context=ActionContext(goal="g", plan=None, environment="staging"),
    )
    assert resolve_environment(action, obs) == "unknown"


def test_resolve_environment_unknown_obs_env_with_production_scope_returns_production():
    """Connector unrecognized env + execution_scope='production' → 'production' (not 'unknown')."""
    obs = ConnectorObservation(source="test", environment="moonbase")
    action = make_action(
        execution_scope="production",
        context=ActionContext(goal="g", plan=None, environment="staging"),
    )
    assert resolve_environment(action, obs) == "production"


def test_resolve_environment_unknown_obs_env_with_non_production_scope_returns_unknown():
    """Connector unrecognized env + non-production scope → 'unknown' (no regression)."""
    obs = ConnectorObservation(source="test", environment="moonbase")
    action = make_action(
        execution_scope="repository",
        context=ActionContext(goal="g", plan=None, environment="staging"),
    )
    assert resolve_environment(action, obs) == "unknown"


def test_resolve_environment_falls_back_to_execution_scope_production_when_no_obs():
    """Without observation, execution_scope='production' → returns 'production'."""
    action = make_action(
        execution_scope="production",
        context=ActionContext(goal="g", plan=None, environment="staging"),
    )
    assert resolve_environment(action, None) == "production"


def test_resolve_environment_falls_back_to_context_env_when_no_obs_and_scope_not_production():
    action = make_action(
        execution_scope="repository",
        context=ActionContext(goal="g", plan=None, environment="development"),
    )
    assert resolve_environment(action, None) == "development"


def test_resolve_environment_observation_none_environment_falls_back_to_scope():
    """observation present but environment field is None → falls back to structural fields."""
    obs = ConnectorObservation(source="test", environment=None)
    action = make_action(
        execution_scope="production",
        context=ActionContext(goal="g", plan=None, environment="staging"),
    )
    assert resolve_environment(action, obs) == "production"


def test_resolve_environment_observation_none_entirely_falls_back_to_context():
    """No observation → uses action.context.environment."""
    action = make_action(context=ActionContext(goal="g", plan=None, environment="test"))
    assert resolve_environment(action, None) == "test"


def test_resolve_environment_unknown_context_env_does_not_reduce_risk_via_scope():
    """Unknown context env + production scope → still returns 'production' via scope tier."""
    action = make_action(
        execution_scope="production",
        context=ActionContext(goal="g", plan=None, environment="unknown"),
    )
    assert resolve_environment(action, None) == "production"


# ---------------------------------------------------------------------------
# resolve_reversibility()
# ---------------------------------------------------------------------------


def test_resolve_reversibility_uses_observation_when_present():
    obs = ConnectorObservation(source="test", is_reversible=False)
    action = make_action(
        reversibility=ActionReversibility(is_reversible=True, difficulty="easy", time_estimate=None)
    )
    assert resolve_reversibility(action, obs) is False


def test_resolve_reversibility_observation_true_overrides_action_false():
    obs = ConnectorObservation(source="test", is_reversible=True)
    action = make_action(
        reversibility=ActionReversibility(is_reversible=False, difficulty="hard", time_estimate=None)
    )
    assert resolve_reversibility(action, obs) is True


def test_resolve_reversibility_falls_back_to_action_when_observation_none():
    action = make_action(
        reversibility=ActionReversibility(is_reversible=False, difficulty="hard", time_estimate=None)
    )
    assert resolve_reversibility(action, None) is False


def test_resolve_reversibility_falls_back_to_action_true_when_no_obs():
    action = make_action(
        reversibility=ActionReversibility(is_reversible=True, difficulty="easy", time_estimate=None)
    )
    assert resolve_reversibility(action, None) is True


def test_resolve_reversibility_falls_back_to_action_when_observation_field_is_none():
    """observation present but is_reversible field is None → falls back to action."""
    obs = ConnectorObservation(source="test", is_reversible=None)
    action = make_action(
        reversibility=ActionReversibility(is_reversible=False, difficulty="hard", time_estimate=None)
    )
    assert resolve_reversibility(action, obs) is False


def test_resolve_reversibility_observation_false_beats_action_reversible():
    """Connector says irreversible; action says reversible → observation wins."""
    obs = ConnectorObservation(source="test", is_reversible=False)
    action = make_action(
        reversibility=ActionReversibility(is_reversible=True, difficulty="easy", time_estimate=None)
    )
    result = resolve_reversibility(action, obs)
    assert result is False


def test_resolve_reversibility_observation_source_does_not_affect_result():
    """source field does not influence reversibility resolution."""
    obs_github = ConnectorObservation(source="github", is_reversible=False)
    obs_cloud = ConnectorObservation(source="cloud", is_reversible=False)
    action = make_action(
        reversibility=ActionReversibility(is_reversible=True, difficulty="easy", time_estimate=None)
    )
    assert resolve_reversibility(action, obs_github) is False
    assert resolve_reversibility(action, obs_cloud) is False
