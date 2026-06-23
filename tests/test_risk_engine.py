"""Tests for the Voscus Core risk scoring engine."""

import pytest

from voscus.engine.action_schema import (
    Action,
    ActionContext,
    ActionPermissions,
    ActionReversibility,
    normalize_environment,
)
from voscus.engine.connector_observation import ConnectorObservation
from voscus.engine.risk_engine import (
    RISK_ENGINE_WEIGHTS,
    RiskEngineError,
    calculate_compliance_risk,
    calculate_financial_risk,
    calculate_operational_risk,
    calculate_risk_score,
    calculate_security_risk,
)
from voscus.engine.risk_score import RiskScore


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_action(**overrides) -> Action:
    defaults = {
        "agent_id": "test-agent",
        "action_type": "code_write",
        "execution_scope": "repository",
        "target_system": "github",
        "target_resource": "repo:org/project",
        "context": ActionContext(goal="Test", plan=None, environment="staging"),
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


def _make_irreversible_action() -> Action:
    return _make_action(
        reversibility=ActionReversibility(
            is_reversible=False, difficulty="hard", time_estimate=None
        ),
    )


def _make_banking_action(expected_loss: int | float | None = None) -> Action:
    payload = {} if expected_loss is None else {"expected_loss": expected_loss}
    return _make_action(
        target_system="banking",
        target_resource="customer-records",
        action_type="data_access",
        payload=payload,
    )


# ---------------------------------------------------------------------------
# Section A — Security risk
# ---------------------------------------------------------------------------


def test_security_risk_no_signals_returns_zero():
    assert calculate_security_risk(_make_action()) == 0.0


def test_security_risk_secrets_detected():
    # TRUST BOUNDARY: was reading from payload["secrets_detected"]
    obs = ConnectorObservation(source="test", secrets_detected=True)
    assert calculate_security_risk(_make_action(), obs) == pytest.approx(0.95)


def test_security_risk_ssl_disabled():
    # TRUST BOUNDARY: was reading from payload["ssl_disabled"]
    obs = ConnectorObservation(source="test", ssl_disabled=True)
    assert calculate_security_risk(_make_action(), obs) == pytest.approx(0.90)


def test_security_risk_permission_escalation_observation():
    # TRUST BOUNDARY: was reading from payload["permission_escalation"]
    obs = ConnectorObservation(source="test", permission_escalation=True)
    assert calculate_security_risk(_make_action(), obs) == pytest.approx(0.80)


def test_security_risk_permission_grant_action_type():
    action = _make_action(action_type="permission_grant")
    assert calculate_security_risk(action) == pytest.approx(0.80)


def test_security_risk_multiple_signals_cap_at_one():
    # TRUST BOUNDARY: was reading from payload; now uses ConnectorObservation
    obs = ConnectorObservation(
        source="test",
        secrets_detected=True,
        ssl_disabled=True,
        permission_escalation=True,
    )
    action = _make_action(action_type="permission_grant")
    assert calculate_security_risk(action, obs) == pytest.approx(1.0)


def test_security_risk_string_true_does_not_trigger():
    # TRUST BOUNDARY: payload["secrets_detected"] is no longer read at all; 0.0 because
    # no observation is provided and action_type is not permission_grant
    action = _make_action(payload={"secrets_detected": "true"})
    assert calculate_security_risk(action) == 0.0


def test_security_risk_false_payload_value_does_not_trigger():
    # TRUST BOUNDARY: payload["secrets_detected"] is no longer read at all
    action = _make_action(payload={"secrets_detected": False})
    assert calculate_security_risk(action) == 0.0


def test_security_risk_integer_one_does_not_trigger():
    # TRUST BOUNDARY: payload["secrets_detected"] is no longer read at all
    action = _make_action(payload={"secrets_detected": 1})
    assert calculate_security_risk(action) == 0.0


def test_security_risk_invalid_action_raises():
    with pytest.raises(RiskEngineError, match="Action instance"):
        calculate_security_risk("not-an-action")  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Section B — Operational risk
# ---------------------------------------------------------------------------


def test_operational_risk_no_signals_returns_zero():
    assert calculate_operational_risk(_make_action()) == 0.0


def test_operational_risk_production_context():
    action = _make_action(context=ActionContext(goal="Test", plan=None, environment="production"))
    assert calculate_operational_risk(action) == pytest.approx(0.30)


def test_operational_risk_prod_alias_context():
    # "prod" normalizes to "production" at schema boundary (via from_dict / normalize_environment).
    # Direct ActionContext construction requires canonical values; use from_dict to exercise alias.
    action_dict = _make_action().to_dict()
    action_dict["context"]["environment"] = "prod"
    action = Action.from_dict(action_dict)
    assert calculate_operational_risk(action) == pytest.approx(0.30)


def test_operational_risk_production_context_case_insensitive():
    # "Production" normalizes to "production" at schema boundary via from_dict.
    action_dict = _make_action().to_dict()
    action_dict["context"]["environment"] = "Production"
    action = Action.from_dict(action_dict)
    assert calculate_operational_risk(action) == pytest.approx(0.30)


def test_operational_risk_production_payload():
    # TRUST BOUNDARY: payload["environment"] is no longer read; context.environment="staging"
    # so production detection does not fire even though payload claims "production"
    action = _make_action(payload={"environment": "production"})
    assert calculate_operational_risk(action) == pytest.approx(0.0)


def test_operational_risk_services_exactly_five_does_not_trigger():
    assert calculate_operational_risk(_make_action(), services_affected=5) == 0.0


def test_operational_risk_services_six_triggers():
    assert calculate_operational_risk(_make_action(), services_affected=6) == pytest.approx(0.30)


def test_operational_risk_irreversible_action():
    assert calculate_operational_risk(_make_irreversible_action()) == pytest.approx(0.40)


def test_operational_risk_users_exactly_100000_does_not_trigger():
    assert calculate_operational_risk(_make_action(), users_affected=100_000) == 0.0


def test_operational_risk_users_100001_triggers():
    assert calculate_operational_risk(_make_action(), users_affected=100_001) == pytest.approx(0.20)


def test_operational_risk_all_signals_cap_at_one():
    action = _make_action(
        context=ActionContext(goal="Test", plan=None, environment="production"),
        reversibility=ActionReversibility(
            is_reversible=False, difficulty="hard", time_estimate=None
        ),
    )
    result = calculate_operational_risk(action, services_affected=6, users_affected=100_001)
    assert result == pytest.approx(1.0)


def test_operational_risk_bool_services_affected_raises():
    with pytest.raises(RiskEngineError, match="services_affected must be an int, got bool"):
        calculate_operational_risk(_make_action(), services_affected=True)  # type: ignore


def test_operational_risk_bool_users_affected_raises():
    with pytest.raises(RiskEngineError, match="users_affected must be an int, got bool"):
        calculate_operational_risk(_make_action(), users_affected=True)  # type: ignore


def test_operational_risk_negative_services_raises():
    with pytest.raises(RiskEngineError, match=">= 0"):
        calculate_operational_risk(_make_action(), services_affected=-1)


def test_operational_risk_invalid_action_raises():
    with pytest.raises(RiskEngineError, match="Action instance"):
        calculate_operational_risk(None)  # type: ignore[arg-type]


def test_execution_scope_production_triggers_production_risk():
    """execution_scope='production' fires +0.30 even when context.environment is not production."""
    action = _make_action(
        execution_scope="production",
        context=ActionContext(goal="Test", plan=None, environment="staging"),
    )
    assert calculate_operational_risk(action) == pytest.approx(0.30)


def test_observation_environment_production_triggers_production_risk():
    """observation.environment='production' fires +0.30 even when context says staging."""
    obs = ConnectorObservation(source="test", environment="production")
    action = _make_action(context=ActionContext(goal="Test", plan=None, environment="staging"))
    assert calculate_operational_risk(action, observation=obs) == pytest.approx(0.30)


def test_observation_reversibility_false_overrides_action_reversible_true():
    """observation.is_reversible=False beats action.reversibility.is_reversible=True → +0.40."""
    obs = ConnectorObservation(source="test", is_reversible=False)
    action = _make_action(
        reversibility=ActionReversibility(is_reversible=True, difficulty="easy", time_estimate=None)
    )
    assert calculate_operational_risk(action, observation=obs) == pytest.approx(0.40)


def test_observation_reversibility_none_falls_back_to_action_reversibility():
    """observation.is_reversible=None → falls back to action.reversibility.is_reversible=False."""
    obs = ConnectorObservation(source="test", is_reversible=None)
    action = _make_action(
        reversibility=ActionReversibility(is_reversible=False, difficulty="hard", time_estimate=None)
    )
    assert calculate_operational_risk(action, observation=obs) == pytest.approx(0.40)


def test_unknown_environment_does_not_get_production_bonus():
    """'unknown' environment alone (with non-production scope) does not get +0.30."""
    action = _make_action(
        execution_scope="repository",
        context=ActionContext(goal="Test", plan=None, environment="unknown"),
    )
    assert calculate_operational_risk(action) == pytest.approx(0.0)


def test_observation_unrecognised_env_with_production_scope_triggers_production_risk():
    """observation.environment='moonbase' (→ unknown) + execution_scope='production' → +0.30."""
    obs = ConnectorObservation(source="test", environment="moonbase")
    action = _make_action(
        execution_scope="production",
        context=ActionContext(goal="Test", plan=None, environment="staging"),
    )
    assert calculate_operational_risk(action, observation=obs) == pytest.approx(0.30)


# ---------------------------------------------------------------------------
# Section C — Compliance risk
# ---------------------------------------------------------------------------


def test_compliance_risk_true_returns_0_70():
    assert calculate_compliance_risk(True) == pytest.approx(0.70)


def test_compliance_risk_false_returns_zero():
    assert calculate_compliance_risk(False) == 0.0


def test_compliance_risk_non_bool_raises():
    with pytest.raises(RiskEngineError, match="policy_violation must be a bool"):
        calculate_compliance_risk(1)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Section D — Financial risk
# ---------------------------------------------------------------------------


def test_financial_risk_non_banking_returns_zero():
    assert calculate_financial_risk(_make_action(target_system="github")) == 0.0


def test_financial_risk_banking_uppercase_target_system():
    action = _make_action(
        target_system="BANKING",
        target_resource="customer-records",
        action_type="data_access",
        payload={"expected_loss": 250_000},
    )
    assert calculate_financial_risk(action) == pytest.approx(0.5)


def test_financial_risk_banking_no_expected_loss_returns_zero():
    assert calculate_financial_risk(_make_banking_action()) == 0.0


def test_financial_risk_banking_zero_expected_loss_returns_zero():
    assert calculate_financial_risk(_make_banking_action(expected_loss=0)) == 0.0


def test_financial_risk_banking_250000_returns_half():
    assert calculate_financial_risk(_make_banking_action(expected_loss=250_000)) == pytest.approx(0.5)


def test_financial_risk_banking_500000_returns_one():
    assert calculate_financial_risk(_make_banking_action(expected_loss=500_000)) == pytest.approx(1.0)


def test_financial_risk_banking_over_limit_caps_at_one():
    assert calculate_financial_risk(_make_banking_action(expected_loss=750_000)) == pytest.approx(1.0)


def test_financial_risk_banking_negative_raises():
    with pytest.raises(RiskEngineError, match=">= 0"):
        calculate_financial_risk(_make_banking_action(expected_loss=-1))


def test_financial_risk_banking_string_raises():
    with pytest.raises(RiskEngineError, match="must be a number"):
        calculate_financial_risk(_make_banking_action(expected_loss="1000"))  # type: ignore


def test_financial_risk_banking_bool_raises():
    with pytest.raises(RiskEngineError, match="got bool"):
        calculate_financial_risk(_make_banking_action(expected_loss=True))  # type: ignore


def test_financial_risk_invalid_action_raises():
    with pytest.raises(RiskEngineError, match="Action instance"):
        calculate_financial_risk(42)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Section E — calculate_risk_score integration
# ---------------------------------------------------------------------------


def test_calculate_risk_score_returns_risk_score_instance():
    result = calculate_risk_score(_make_action())
    assert isinstance(result, RiskScore)


def test_calculate_risk_score_uses_risk_engine_weights():
    result = calculate_risk_score(_make_action())
    assert result.weights == RISK_ENGINE_WEIGHTS


def test_calculate_risk_score_all_zero_signals():
    result = calculate_risk_score(_make_action())
    assert result.security_risk == 0.0
    assert result.operational_risk == 0.0
    assert result.compliance_risk == 0.0
    assert result.financial_risk == 0.0
    assert result.overall_risk == pytest.approx(0.0)


def test_calculate_risk_score_weighted_overall_correct():
    # Only compliance fires: compliance_risk=0.70, weight=0.05 → overall=0.035
    result = calculate_risk_score(_make_action(), policy_violation=True)
    assert result.compliance_risk == pytest.approx(0.70)
    assert result.overall_risk == pytest.approx(0.70 * 0.05)


def test_calculate_risk_score_financial_does_not_affect_overall_risk():
    # financial=0.00 weight means banking expected_loss has zero impact on overall_risk
    action_high_loss = _make_banking_action(expected_loss=1_000_000)
    action_no_loss = _make_banking_action()

    result_high = calculate_risk_score(action_high_loss)
    result_none = calculate_risk_score(action_no_loss)

    assert result_high.financial_risk == pytest.approx(1.0)
    assert result_none.financial_risk == pytest.approx(0.0)
    assert result_high.overall_risk == pytest.approx(result_none.overall_risk)


def test_calculate_risk_score_invalid_action_raises():
    with pytest.raises(RiskEngineError, match="Action instance"):
        calculate_risk_score("bad")  # type: ignore[arg-type]


def test_calculate_risk_score_bool_services_affected_raises():
    with pytest.raises(RiskEngineError, match="services_affected must be an int, got bool"):
        calculate_risk_score(_make_action(), services_affected=True)  # type: ignore


def test_calculate_risk_score_bool_users_affected_raises():
    with pytest.raises(RiskEngineError, match="users_affected must be an int, got bool"):
        calculate_risk_score(_make_action(), users_affected=True)  # type: ignore


def test_calculate_risk_score_non_bool_policy_violation_raises():
    with pytest.raises(RiskEngineError, match="policy_violation must be a bool"):
        calculate_risk_score(_make_action(), policy_violation=1)  # type: ignore[arg-type]
