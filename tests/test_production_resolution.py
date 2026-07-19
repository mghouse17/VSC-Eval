"""Tests for the canonical production resolver (voscus.domain.environment).

Covers the invariant that risk scoring, the decision floor, and the resolver all
derive "production" identically (anti-drift), plus normalization, per-source
signal reporting, the monotonic fail-safe OR, and independence from risk weights.
"""

from __future__ import annotations

import itertools

import pytest

from voscus.domain.environment import (
    ProductionSignals,
    normalize_environment,
    normalize_execution_scope,
    production_signals,
)
from voscus.engine.action_schema import (
    Action,
    ActionContext,
    ActionPermissions,
    ActionReversibility,
)
from voscus.engine.blast_radius import SoftwareBlastRadius
from voscus.engine.connector_observation import ConnectorObservation
from voscus.engine.decision_engine import make_decision
from voscus.engine.policy_engine import PolicyEvaluationResult
from voscus.engine.risk_engine import RISK_ENGINE_WEIGHTS, calculate_operational_risk
from voscus.engine.risk_score import DEFAULT_RISK_WEIGHTS, RiskScore
from voscus.engine.types import FinalDecision, PolicyDecision


# ---------------------------------------------------------------------------
# Normalization
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw, expected",
    [
        (None, None),
        ("production", "production"),
        (" production ", "production"),
        ("\tPROD\n", "prod"),
        ("Production", "production"),
        ("STAGING", "staging"),
    ],
)
def test_normalize_environment(raw, expected):
    assert normalize_environment(raw) == expected


@pytest.mark.parametrize(
    "raw, expected",
    [
        (None, None),
        ("production", "production"),
        (" Production\t", "production"),
        ("repository", "repository"),
    ],
)
def test_normalize_execution_scope(raw, expected):
    assert normalize_execution_scope(raw) == expected


# ---------------------------------------------------------------------------
# ProductionSignals — per-source reporting
# ---------------------------------------------------------------------------


def test_production_signals_execution_scope_only():
    sig = production_signals(
        execution_scope="production", observed_environment=None, claimed_environment="staging"
    )
    assert sig == ProductionSignals(
        execution_scope=True, observed_environment=False, claimed_environment=False
    )
    assert sig.is_production is True
    assert sig.sources == ("execution_scope",)


def test_production_signals_observed_environment_whitespace_and_case():
    sig = production_signals(
        execution_scope="repository", observed_environment=" PROD\t", claimed_environment="staging"
    )
    assert sig.observed_environment is True
    assert sig.execution_scope is False
    assert sig.claimed_environment is False
    assert sig.sources == ("observed_environment",)


def test_production_signals_claimed_environment_whitespace():
    sig = production_signals(
        execution_scope="repository", observed_environment=None, claimed_environment=" production "
    )
    assert sig.claimed_environment is True
    assert sig.sources == ("claimed_environment",)


def test_production_signals_none_fire():
    sig = production_signals(
        execution_scope="repository", observed_environment="staging", claimed_environment="local"
    )
    assert sig == ProductionSignals(
        execution_scope=False, observed_environment=False, claimed_environment=False
    )
    assert sig.is_production is False
    assert sig.sources == ()


def test_production_signals_all_fire_in_stable_order():
    sig = production_signals(
        execution_scope="production", observed_environment="prod", claimed_environment="production"
    )
    assert sig.is_production is True
    assert sig.sources == ("execution_scope", "observed_environment", "claimed_environment")


# ---------------------------------------------------------------------------
# Monotonic, fail-safe OR — no source suppression
# ---------------------------------------------------------------------------


def test_observed_non_production_does_not_suppress_claimed_production():
    """A connector-observed 'staging' must not erase a claimed 'production'."""
    sig = production_signals(
        execution_scope="repository", observed_environment="staging", claimed_environment="production"
    )
    assert sig.is_production is True


def test_claimed_non_production_does_not_suppress_observed_production():
    """A claimed 'local' must not erase a connector-observed 'production'."""
    sig = production_signals(
        execution_scope="repository", observed_environment="production", claimed_environment="local"
    )
    assert sig.is_production is True


_SCOPES = ("production", "repository")
_OBSERVED = ("production", "staging", None)
_CLAIMED = ("production", "staging")


@pytest.mark.parametrize("scope, observed, claimed", itertools.product(_SCOPES, _OBSERVED, _CLAIMED))
def test_contradictory_matrix_is_monotonic_or(scope, observed, claimed):
    expected = (
        scope == "production"
        or observed in {"production", "prod"}
        or claimed in {"production", "prod"}
    )
    assert (
        production_signals(
            execution_scope=scope,
            observed_environment=observed,
            claimed_environment=claimed,
        ).is_production
        is expected
    )


# ---------------------------------------------------------------------------
# Shared semantics across consumers (anti-drift)
# ---------------------------------------------------------------------------


def _action(execution_scope: str, claimed_env: str, *, action_type: str, is_reversible: bool) -> Action:
    return Action(
        agent_id="test-agent",
        action_type=action_type,
        execution_scope=execution_scope,
        target_system="test-system",
        target_resource="test-resource",
        context=ActionContext(goal="g", plan=None, environment=claimed_env),
        permissions=ActionPermissions(roles=(), can_override=False, requires_approval=False),
        reversibility=ActionReversibility(
            is_reversible=is_reversible,
            difficulty="easy" if is_reversible else "irreversible",
            time_estimate=None,
        ),
        payload={},
    )


def _observation(observed_env: str | None) -> ConnectorObservation | None:
    if observed_env is None:
        return None
    return ConnectorObservation(source="test", environment=observed_env)


def _policy_allow() -> PolicyEvaluationResult:
    from datetime import datetime, timezone

    return PolicyEvaluationResult(
        decision=PolicyDecision.ALLOW,
        matched_rules=(),
        reasons=(),
        level=None,
        policy_name="test-policy",
        policy_version="2026.06.09",
        matched_count=0,
        evaluated_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )


def _low_risk() -> RiskScore:
    return RiskScore(
        security_risk=0.0,
        operational_risk=0.0,
        compliance_risk=0.0,
        financial_risk=0.0,
        weights=RISK_ENGINE_WEIGHTS,
    )


def _blast_radius() -> SoftwareBlastRadius:
    return SoftwareBlastRadius(
        affected_systems=["test-system"],
        scope="team",
        affected_users=0,
        is_reversible=False,
        recovery_difficulty="impossible",
        recovery_time_minutes=1440,
        human_summary="Test blast radius affecting 1 system(s): test-system. Scope is team.",
    )


@pytest.mark.parametrize("scope, observed, claimed", itertools.product(_SCOPES, _OBSERVED, _CLAIMED))
def test_resolver_risk_engine_and_floor_agree_on_production(scope, observed, claimed):
    """The resolver, the risk engine, and the decision floor must never disagree."""
    resolver_verdict = production_signals(
        execution_scope=scope, observed_environment=observed, claimed_environment=claimed
    ).is_production

    obs = _observation(observed)

    # Risk engine: a reversible action with no other operational signal scores
    # operational 0.30 iff production, 0.0 otherwise.
    reversible = _action(scope, claimed, action_type="code_write", is_reversible=True)
    operational = calculate_operational_risk(reversible, observation=obs)
    risk_verdict = operational == pytest.approx(0.30)
    assert operational == pytest.approx(0.30 if resolver_verdict else 0.0)

    # Decision floor: an irreversible data_mutate is BLOCK iff production,
    # otherwise ESCALATE (the data_mutate minimum-escalate floor).
    irreversible_mutate = _action(scope, claimed, action_type="data_mutate", is_reversible=False)
    result = make_decision(
        irreversible_mutate, _policy_allow(), _low_risk(), _blast_radius(), obs
    )
    floor_verdict = result.decision == FinalDecision.BLOCK
    assert result.decision == (
        FinalDecision.BLOCK if resolver_verdict else FinalDecision.ESCALATE
    )

    assert resolver_verdict == risk_verdict == floor_verdict


# ---------------------------------------------------------------------------
# Production classification is independent of risk weights
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("weights", [DEFAULT_RISK_WEIGHTS, RISK_ENGINE_WEIGHTS])
def test_floor_production_classification_independent_of_risk_weights(weights):
    """Whatever the RiskScore weights, an irreversible production data_mutate BLOCKs."""
    action = _action("production", "staging", action_type="data_mutate", is_reversible=False)
    risk = RiskScore(
        security_risk=0.1,
        operational_risk=0.1,
        compliance_risk=0.1,
        financial_risk=0.1,
        weights=weights,
    )
    result = make_decision(action, _policy_allow(), risk, _blast_radius())
    assert result.decision == FinalDecision.BLOCK
