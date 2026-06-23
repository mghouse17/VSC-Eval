"""Phase 0 trust-boundary hardening tests.

Verifies the six gaps closed in this phase:
  1. Observation seam exists in /decisions (derive_connector_observation)
  2. facts_source provenance field in EvaluationResult and HTTP response
  3. Reversibility resolution is consistent between risk_engine and blast_radius
  4. Environment normalization flows through from schema to production detection
  5. Production detection honors execution_scope and observation
  6. Unknown environments never reduce risk below what other signals imply

Sections:
  A. Engine-level contradiction tests (connector overrides agent)
  B. Unknown environment — cannot reduce risk
  C. facts_source provenance
  D. Phase 0 seam
  E. HTTP route — facts_source in response
"""

from __future__ import annotations

import pytest

from tests.factories import make_action, make_action_dict, make_policy_set, make_rule
from voscus.engine.action_schema import Action, ActionContext, ActionReversibility
from voscus.engine.connector_observation import ConnectorObservation
from voscus.engine.observation_seam import derive_connector_observation
from voscus.engine.orchestrator import evaluate_action
from voscus.engine.risk_engine import calculate_operational_risk
from voscus.engine.types import FactsSource


# ---------------------------------------------------------------------------
# A. Engine-level contradiction tests: connector overrides agent
# ---------------------------------------------------------------------------


def test_connector_environment_overrides_agent_environment():
    """Connector says production; agent says development → production risk fires."""
    obs = ConnectorObservation(source="test", environment="production")
    action = make_action(context=ActionContext(goal="Deploy", plan=None, environment="development"))

    result = evaluate_action(action=action, policy_set=make_policy_set(), observation=obs)

    assert result.decision_result.risk_scores.operational_risk >= 0.30
    assert result.facts_source is FactsSource.CONNECTOR_OBSERVED


def test_connector_reversibility_overrides_agent_reversibility():
    """Connector says irreversible; agent says reversible → +0.40 operational risk."""
    obs = ConnectorObservation(source="test", is_reversible=False)
    action = make_action(
        reversibility=ActionReversibility(is_reversible=True, difficulty="easy", time_estimate=None)
    )

    op_risk = calculate_operational_risk(action, observation=obs)

    assert op_risk >= 0.40


def test_agent_environment_cannot_reduce_risk_when_connector_disagrees():
    """Agent says staging; connector says production → production risk applies."""
    obs = ConnectorObservation(source="test", environment="production")
    action = make_action(context=ActionContext(goal="Test", plan=None, environment="staging"))

    op_risk = calculate_operational_risk(action, observation=obs)

    assert op_risk >= 0.30


def test_agent_reversibility_cannot_reduce_risk_when_connector_disagrees():
    """Agent says reversible; connector says irreversible → irreversible risk applies."""
    obs = ConnectorObservation(source="test", is_reversible=False)
    action = make_action(
        reversibility=ActionReversibility(is_reversible=True, difficulty="easy", time_estimate=None)
    )

    op_risk = calculate_operational_risk(action, observation=obs)

    assert op_risk >= 0.40


def test_connector_reversibility_false_observation_beats_action_true_in_full_pipeline():
    """Full evaluate_action: observation.is_reversible=False beats action.reversibility=True."""
    obs = ConnectorObservation(source="test", is_reversible=False)
    action = make_action(
        reversibility=ActionReversibility(is_reversible=True, difficulty="easy", time_estimate=None)
    )

    result = evaluate_action(action=action, policy_set=make_policy_set(), observation=obs)

    assert result.decision_result.risk_scores.operational_risk >= 0.40
    assert result.facts_source is FactsSource.CONNECTOR_OBSERVED


# ---------------------------------------------------------------------------
# B. Unknown environment — cannot reduce risk
# ---------------------------------------------------------------------------


def test_unknown_environment_does_not_get_production_bonus():
    """'unknown' context.environment alone does not grant the +0.30 production bonus."""
    action = make_action(
        context=ActionContext(goal="Test", plan=None, environment="unknown"),
        execution_scope="repository",
    )

    op_risk = calculate_operational_risk(action)

    assert op_risk < 0.30


def test_unknown_environment_does_not_reduce_production_risk_when_scope_is_production():
    """execution_scope='production' triggers production risk even when env is 'unknown'."""
    action = make_action(
        context=ActionContext(goal="Test", plan=None, environment="unknown"),
        execution_scope="production",
    )

    op_risk = calculate_operational_risk(action)

    assert op_risk >= 0.30


def test_unknown_environment_does_not_reduce_production_risk_when_observation_says_production():
    """Observation env='production' overrides unknown context env → production risk applies."""
    obs = ConnectorObservation(source="test", environment="production")
    action = make_action(
        context=ActionContext(goal="Test", plan=None, environment="unknown"),
        execution_scope="repository",
    )

    op_risk = calculate_operational_risk(action, observation=obs)

    assert op_risk >= 0.30


def test_connector_unrecognised_env_with_production_scope_triggers_production_risk():
    """Connector supplies unrecognised env; execution_scope='production' safety net still fires."""
    obs = ConnectorObservation(source="test", environment="prod-eu")
    action = make_action(
        execution_scope="production",
        context=ActionContext(goal="Test", plan=None, environment="staging"),
    )
    op_risk = calculate_operational_risk(action, observation=obs)
    assert op_risk >= 0.30


def test_unknown_environment_via_unrecognised_string_still_triggers_production_via_scope():
    """Agent supplies 'moonbase' (normalizes to 'unknown'); execution_scope='production' still fires."""
    action_dict = make_action().to_dict()
    action_dict["context"]["environment"] = "moonbase"
    action_dict["execution_scope"] = "production"
    action = Action.from_dict(action_dict)
    assert action.context.environment == "unknown"

    op_risk = calculate_operational_risk(action)

    assert op_risk >= 0.30


def test_unknown_environment_with_production_scope_gives_high_risk_in_full_pipeline():
    """Full pipeline: unknown env + production scope + irreversible → high operational risk."""
    action = make_action(
        context=ActionContext(goal="Test", plan=None, environment="unknown"),
        execution_scope="production",
        reversibility=ActionReversibility(is_reversible=False, difficulty="hard", time_estimate=None),
    )

    result = evaluate_action(action=action, policy_set=make_policy_set())

    # production (+0.30) + irreversible (+0.40) = 0.70
    assert result.decision_result.risk_scores.operational_risk >= 0.70


def test_unknown_environment_with_production_scope_triggers_require_approval_or_higher():
    """Unknown env + production scope → decision engine escalates."""
    policy = make_policy_set(
        require_approval=[make_rule(id="block-production-scope", conditions={"execution_scope": "production"})]
    )
    action = make_action(
        context=ActionContext(goal="Test", plan=None, environment="unknown"),
        execution_scope="production",
    )

    result = evaluate_action(action=action, policy_set=policy)

    # Policy escalates on execution_scope="production" regardless of context.environment
    assert result.decision_result.triggered_rules == ("block-production-scope",)


# ---------------------------------------------------------------------------
# C. facts_source provenance
# ---------------------------------------------------------------------------


def test_facts_source_is_agent_declared_without_observation():
    result = evaluate_action(action=make_action(), policy_set=make_policy_set(), observation=None)

    assert result.facts_source is FactsSource.AGENT_DECLARED


def test_facts_source_is_connector_observed_with_observation():
    obs = ConnectorObservation(source="test")
    result = evaluate_action(action=make_action(), policy_set=make_policy_set(), observation=obs)

    assert result.facts_source is FactsSource.CONNECTOR_OBSERVED


def test_facts_source_appears_in_response_dict():
    result = evaluate_action(action=make_action(), policy_set=make_policy_set())

    d = result.to_dict()
    assert "facts_source" in d
    assert d["facts_source"] == "agent_declared"


def test_facts_source_connector_observed_in_response_dict():
    obs = ConnectorObservation(source="test")
    result = evaluate_action(action=make_action(), policy_set=make_policy_set(), observation=obs)

    assert result.to_dict()["facts_source"] == "connector_observed"


def test_facts_source_is_str_enum_instance():
    result = evaluate_action(action=make_action(), policy_set=make_policy_set())

    assert isinstance(result.facts_source, FactsSource)
    assert isinstance(result.facts_source, str)  # FactsSource is a str enum


def test_facts_source_agent_declared_serializes_correctly():
    assert FactsSource.AGENT_DECLARED == "agent_declared"
    assert FactsSource.CONNECTOR_OBSERVED == "connector_observed"


# ---------------------------------------------------------------------------
# D. Phase 0 seam
# ---------------------------------------------------------------------------


def test_derive_connector_observation_returns_none_in_phase0():
    action = make_action()
    assert derive_connector_observation(action) is None


def test_derive_connector_observation_returns_none_for_any_target_system():
    for target in ["github", "cloud", "banking", "ci"]:
        action = make_action(target_system=target, target_resource="any-resource")
        assert derive_connector_observation(action) is None


# ---------------------------------------------------------------------------
# E. HTTP route — facts_source in response
# ---------------------------------------------------------------------------


def test_decisions_route_includes_facts_source_in_response():
    """POST /decisions returns facts_source='agent_declared' in Phase 0 (no connector)."""
    from tests.test_decisions_route import _client, _headers, _valid_payload

    response = _client().post("/decisions", json=_valid_payload(), headers=_headers())

    assert response.status_code == 200
    body = response.get_json()
    assert "facts_source" in body
    assert body["facts_source"] == "agent_declared"


def test_decisions_route_facts_source_is_agent_declared_because_phase0_seam_returns_none():
    """Phase 0: derive_connector_observation always returns None → facts_source=agent_declared."""
    from tests.test_decisions_route import _client, _headers, _valid_payload

    response = _client().post("/decisions", json=_valid_payload(), headers=_headers())
    body = response.get_json()

    assert body["facts_source"] == FactsSource.AGENT_DECLARED
