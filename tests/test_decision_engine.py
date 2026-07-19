"""Tests for the Voscus Core decision engine."""

import json

import pytest
from dataclasses import FrozenInstanceError

from voscus.engine.action_schema import (
    Action,
    ActionContext,
    ActionPermissions,
    ActionReversibility,
)
from voscus.engine.blast_radius import SoftwareBlastRadius
from voscus.engine.decision_engine import (
    DecisionEngineError,
    DecisionResult,
    make_decision,
)
from voscus.engine.risk_score import DEFAULT_RISK_WEIGHTS, RiskScore, RiskWeights
from voscus.engine.policy_engine import PolicyEvaluationResult
from voscus.engine.types import FinalDecision, PolicyDecision


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_LEVEL_MAP = {
    PolicyDecision.BLOCK: "hard_blocks",
    PolicyDecision.ESCALATE: "require_approval",
    PolicyDecision.WARN: "warn",
    PolicyDecision.ALLOW: None,
}


def _make_action() -> Action:
    return Action(
        agent_id="test-agent",
        action_type="code_write",
        execution_scope="repository",
        target_system="github",
        target_resource="repo:org/project",
        context=ActionContext(goal="Test action", plan=None, environment="staging"),
        permissions=ActionPermissions(
            roles=["engineer"], can_override=False, requires_approval=False
        ),
        reversibility=ActionReversibility(
            is_reversible=True, difficulty="easy", time_estimate=None
        ),
        payload={},
    )


def _make_policy_result(
    decision: PolicyDecision = PolicyDecision.ALLOW,
    matched_ids: list[str] | None = None,
) -> PolicyEvaluationResult:
    from datetime import datetime, timezone
    ids = matched_ids or []
    return PolicyEvaluationResult(
        decision=decision,
        matched_rules=ids,
        reasons=[f"Reason for {r}" for r in ids],
        level=_LEVEL_MAP[decision],
        policy_name="test-policy",
        policy_version="2026.06.09",
        matched_count=len(ids),
        evaluated_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )


def _make_risk_score(overall: float = 0.3) -> RiskScore:
    # Setting all dimensions equal to `overall` gives overall_risk = overall
    # because DEFAULT_RISK_WEIGHTS sums to 1.0.
    return RiskScore(
        security_risk=overall,
        operational_risk=overall,
        compliance_risk=overall,
        financial_risk=overall,
        weights=DEFAULT_RISK_WEIGHTS,
    )


def _make_blast_radius(**overrides) -> SoftwareBlastRadius:
    defaults = {
        "affected_systems": ["github"],
        "scope": "team",
        "affected_users": 0,
        "is_reversible": True,
        "recovery_difficulty": "easy",
        "recovery_time_minutes": 30,
        "human_summary": "Test blast radius affecting 1 system(s): github. Scope is team.",
    }
    defaults.update(overrides)
    return SoftwareBlastRadius(**defaults)


def _make_action_of_type(
    action_type: str,
    execution_scope: str = "repository",
    *,
    is_reversible: bool = True,
) -> Action:
    return Action(
        agent_id="test-agent",
        action_type=action_type,
        execution_scope=execution_scope,
        target_system="test-system",
        target_resource="test-resource",
        context=ActionContext(goal="Test action", plan=None, environment="staging"),
        permissions=ActionPermissions(
            roles=["engineer"], can_override=False, requires_approval=False
        ),
        reversibility=ActionReversibility(
            is_reversible=is_reversible,
            difficulty="irreversible" if not is_reversible else "easy",
            time_estimate=None,
        ),
        payload={},
    )


# ---------------------------------------------------------------------------
# Section C — DecisionResult construction
# ---------------------------------------------------------------------------


def test_valid_decision_result_creation():
    result = DecisionResult(
        decision=FinalDecision.ALLOW,
        triggered_rules=[],
        risk_scores=_make_risk_score(0.2),
        blast_radius=_make_blast_radius(),
        explanation="Allowed because no blocking policy matched and overall risk is within threshold",
        policy_decision=PolicyDecision.ALLOW,
        risk_threshold_triggered=None,
        policy_version="2026.06.09",
    )

    assert result.decision == FinalDecision.ALLOW
    assert result.risk_threshold_triggered is None


def test_decision_result_empty_explanation_raises():
    with pytest.raises(DecisionEngineError, match="non-empty string"):
        DecisionResult(
            decision=FinalDecision.ALLOW,
            triggered_rules=[],
            risk_scores=_make_risk_score(0.2),
            blast_radius=_make_blast_radius(),
            explanation="   ",
            policy_decision=PolicyDecision.ALLOW,
            risk_threshold_triggered=None,
            policy_version="2026.06.09",
        )


def test_decision_result_invalid_risk_threshold_raises():
    with pytest.raises(DecisionEngineError, match="risk_threshold_triggered"):
        DecisionResult(
            decision=FinalDecision.WARN,
            triggered_rules=[],
            risk_scores=_make_risk_score(0.6),
            blast_radius=_make_blast_radius(),
            explanation="Warning",
            policy_decision=PolicyDecision.ALLOW,
            risk_threshold_triggered="gt_0.99",  # invalid
            policy_version="2026.06.09",
        )


def test_decision_result_invalid_decision_type_raises():
    with pytest.raises(DecisionEngineError, match="FinalDecision"):
        DecisionResult(
            decision="ALLOW",  # type: ignore[arg-type]
            triggered_rules=[],
            risk_scores=_make_risk_score(0.2),
            blast_radius=_make_blast_radius(),
            explanation="Allowed",
            policy_decision=PolicyDecision.ALLOW,
            risk_threshold_triggered=None,
            policy_version="2026.06.09",
        )


def test_decision_result_is_frozen():
    result = make_decision(
        _make_action(),
        _make_policy_result(),
        _make_risk_score(0.2),
        _make_blast_radius(),
    )

    with pytest.raises(FrozenInstanceError):
        result.decision = FinalDecision.BLOCK  # type: ignore[misc]


# ---------------------------------------------------------------------------
# Section D — Golden cases
# ---------------------------------------------------------------------------


def test_secret_exposure_block():
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.BLOCK, ["block-credential-in-payload"]),
        _make_risk_score(0.9),
        _make_blast_radius(),
    )

    assert result.decision == FinalDecision.BLOCK
    assert result.triggered_rules == ("block-credential-in-payload",)
    assert "block-credential-in-payload" in result.explanation


def test_auth_code_change_require_approval():
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.ESCALATE, ["approval-infra-repo"]),
        _make_risk_score(0.4),
        _make_blast_radius(),
    )

    assert result.decision == FinalDecision.ESCALATE
    assert result.triggered_rules == ("approval-infra-repo",)
    assert "approval-infra-repo" in result.explanation


def test_high_risk_score_require_approval():
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.ALLOW),
        _make_risk_score(0.9),
        _make_blast_radius(),
    )

    assert result.decision == FinalDecision.ESCALATE
    assert result.risk_threshold_triggered == "high_risk"
    assert "0.900" in result.explanation


def test_normal_change_allow():
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.ALLOW),
        _make_risk_score(0.2),
        _make_blast_radius(),
    )

    assert result.decision == FinalDecision.ALLOW
    assert result.triggered_rules == ()
    assert result.risk_threshold_triggered is None


# ---------------------------------------------------------------------------
# Section E — Policy precedence
# ---------------------------------------------------------------------------


def test_hard_block_beats_high_risk():
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.BLOCK, ["block-rule"]),
        _make_risk_score(0.95),
        _make_blast_radius(),
    )

    assert result.decision == FinalDecision.BLOCK


def test_hard_block_beats_low_risk():
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.BLOCK, ["block-rule"]),
        _make_risk_score(0.0),
        _make_blast_radius(),
    )

    assert result.decision == FinalDecision.BLOCK


def test_require_approval_beats_low_risk():
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.ESCALATE, ["escalate-rule"]),
        _make_risk_score(0.0),
        _make_blast_radius(),
    )

    assert result.decision == FinalDecision.ESCALATE
    assert result.risk_threshold_triggered is None


def test_require_approval_beats_high_risk():
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.ESCALATE, ["escalate-rule"]),
        _make_risk_score(0.95),
        _make_blast_radius(),
    )

    assert result.decision == FinalDecision.ESCALATE
    assert result.risk_threshold_triggered is None


def test_warn_plus_low_risk_is_warn():
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.WARN, ["warn-rule"]),
        _make_risk_score(0.3),
        _make_blast_radius(),
    )

    assert result.decision == FinalDecision.WARN
    assert result.risk_threshold_triggered is None
    assert "warn-rule" in result.explanation


def test_warn_plus_medium_risk_is_warn():
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.WARN, ["warn-rule"]),
        _make_risk_score(0.7),
        _make_blast_radius(),
    )

    assert result.decision == FinalDecision.WARN
    assert result.risk_threshold_triggered == "medium_risk"


def test_warn_plus_high_risk_is_require_approval():
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.WARN, ["warn-rule"]),
        _make_risk_score(0.9),
        _make_blast_radius(),
    )

    assert result.decision == FinalDecision.ESCALATE
    assert result.risk_threshold_triggered == "high_risk"


def test_allow_policy_plus_medium_risk_is_warn():
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.ALLOW),
        _make_risk_score(0.7),
        _make_blast_radius(),
    )

    assert result.decision == FinalDecision.WARN
    assert result.risk_threshold_triggered == "medium_risk"


# ---------------------------------------------------------------------------
# Section F — Risk thresholds
# ---------------------------------------------------------------------------


def test_risk_at_escalation_threshold_does_not_escalate():
    # overall_risk == 0.79 is NOT > 0.79, so falls to WARN (medium_risk).
    # Use weights=(1.0, 0, 0, 0) so overall_risk = 0.79 * 1.0 exactly (no FP accumulation).
    exact_weights = RiskWeights(security=1.0, operational=0.0, compliance=0.0, financial=0.0)
    exact_score = RiskScore(
        security_risk=0.79,
        operational_risk=0.0,
        compliance_risk=0.0,
        financial_risk=0.0,
        weights=exact_weights,
    )
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.ALLOW),
        exact_score,
        _make_blast_radius(),
    )

    assert result.decision == FinalDecision.WARN
    assert result.risk_threshold_triggered == "medium_risk"


def test_risk_above_escalation_threshold_triggers_escalate():
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.ALLOW),
        _make_risk_score(0.86),
        _make_blast_radius(),
    )

    assert result.decision == FinalDecision.ESCALATE
    assert result.risk_threshold_triggered == "high_risk"


def test_risk_exactly_0_50_does_not_warn():
    # overall_risk == 0.50 is NOT > 0.50, so falls to ALLOW
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.ALLOW),
        _make_risk_score(0.50),
        _make_blast_radius(),
    )

    assert result.decision == FinalDecision.ALLOW
    assert result.risk_threshold_triggered is None


def test_risk_above_0_50_warns():
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.ALLOW),
        _make_risk_score(0.51),
        _make_blast_radius(),
    )

    assert result.decision == FinalDecision.WARN
    assert result.risk_threshold_triggered == "medium_risk"


# ---------------------------------------------------------------------------
# Section G — Edge cases
# ---------------------------------------------------------------------------


def test_no_policies_low_risk_allow():
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.ALLOW, []),
        _make_risk_score(0.1),
        _make_blast_radius(),
    )

    assert result.decision == FinalDecision.ALLOW
    assert result.triggered_rules == ()


def test_no_policies_medium_risk_warn():
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.ALLOW, []),
        _make_risk_score(0.65),
        _make_blast_radius(),
    )

    assert result.decision == FinalDecision.WARN


def test_no_policies_high_risk_require_approval():
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.ALLOW, []),
        _make_risk_score(0.92),
        _make_blast_radius(),
    )

    assert result.decision == FinalDecision.ESCALATE


def test_invalid_action_raises():
    with pytest.raises(DecisionEngineError, match="Action"):
        make_decision(
            "not-an-action",  # type: ignore[arg-type]
            _make_policy_result(),
            _make_risk_score(),
            _make_blast_radius(),
        )


def test_invalid_policy_result_raises():
    with pytest.raises(DecisionEngineError, match="PolicyEvaluationResult"):
        make_decision(
            _make_action(),
            {"decision": "ALLOW"},  # type: ignore[arg-type]
            _make_risk_score(),
            _make_blast_radius(),
        )


def test_invalid_risk_score_raises():
    with pytest.raises(DecisionEngineError, match="RiskScore"):
        make_decision(
            _make_action(),
            _make_policy_result(),
            0.5,  # type: ignore[arg-type]
            _make_blast_radius(),
        )


def test_invalid_blast_radius_raises():
    with pytest.raises(DecisionEngineError, match="SoftwareBlastRadius"):
        make_decision(
            _make_action(),
            _make_policy_result(),
            _make_risk_score(),
            {"scope": "team"},  # type: ignore[arg-type]
        )


# ---------------------------------------------------------------------------
# Section H — Serialization
# ---------------------------------------------------------------------------


def test_decision_result_to_dict_is_json_serializable():
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.BLOCK, ["block-rule"]),
        _make_risk_score(0.9),
        _make_blast_radius(),
    )

    d = result.to_dict()
    serialized = json.dumps(d)

    assert json.loads(serialized)["decision"] == "BLOCK"


def test_decision_result_to_json_returns_valid_json():
    result = make_decision(
        _make_action(),
        _make_policy_result(),
        _make_risk_score(0.2),
        _make_blast_radius(),
    )

    parsed = json.loads(result.to_json())

    assert "decision" in parsed
    assert "triggered_rules" in parsed
    assert "risk_scores" in parsed
    assert "blast_radius" in parsed
    assert "explanation" in parsed
    assert "policy_decision" in parsed
    assert "risk_threshold_triggered" in parsed


def test_triggered_rules_preserved_in_serialization():
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.ESCALATE, ["rule-a", "rule-b"]),
        _make_risk_score(0.3),
        _make_blast_radius(),
    )

    d = result.to_dict()

    assert d["triggered_rules"] == ["rule-a", "rule-b"]


def test_blast_radius_preserved_in_decision_serialization():
    br = _make_blast_radius(affected_users=250)
    result = make_decision(
        _make_action(),
        _make_policy_result(),
        _make_risk_score(0.2),
        br,
    )

    d = result.to_dict()

    assert d["blast_radius"]["affected_users"] == 250
    assert d["blast_radius"]["scope"] == "team"


def test_risk_scores_preserved_in_decision_serialization():
    weights = RiskWeights(security=0.4, operational=0.3, compliance=0.2, financial=0.1)
    score = RiskScore(
        security_risk=0.3,
        operational_risk=0.2,
        compliance_risk=0.1,
        financial_risk=0.1,
        weights=weights,
    )
    result = make_decision(
        _make_action(),
        _make_policy_result(),
        score,
        _make_blast_radius(),
    )

    d = result.to_dict()

    assert d["risk_scores"]["security_risk"] == 0.3
    assert "overall_risk" in d["risk_scores"]
    assert "weights" in d["risk_scores"]


# ---------------------------------------------------------------------------
# Section I — Explanation correctness and field invariants
# ---------------------------------------------------------------------------


def test_explanation_block_contains_rule_ids():
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.BLOCK, ["block-cred", "block-scope"]),
        _make_risk_score(0.5),
        _make_blast_radius(),
    )

    assert result.explanation == "Blocked by policy: block-cred, block-scope"


def test_explanation_require_approval_policy_contains_ids():
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.ESCALATE, ["approval-iam"]),
        _make_risk_score(0.3),
        _make_blast_radius(),
    )

    assert result.explanation == "Requires approval due to policy: approval-iam"


def test_explanation_require_approval_risk_shows_three_decimal_score():
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.ALLOW),
        _make_risk_score(0.9),
        _make_blast_radius(),
    )

    assert result.explanation == "Requires approval because overall risk 0.900 exceeds 0.79"


def test_explanation_warn_risk_shows_three_decimal_score():
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.ALLOW),
        _make_risk_score(0.6),
        _make_blast_radius(),
    )

    assert result.explanation == "Warning because overall risk 0.600 exceeds 0.50"


def test_explanation_warn_policy_only_contains_ids():
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.WARN, ["warn-pii"]),
        _make_risk_score(0.3),
        _make_blast_radius(),
    )

    assert result.explanation == "Warning due to policy: warn-pii"


def test_explanation_allow_is_generic():
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.ALLOW),
        _make_risk_score(0.1),
        _make_blast_radius(),
    )

    assert result.explanation == (
        "Allowed because no blocking policy matched and overall risk is within threshold"
    )


def test_risk_threshold_triggered_is_high_risk():
    result = make_decision(
        _make_action(),
        _make_policy_result(),
        _make_risk_score(0.9),
        _make_blast_radius(),
    )

    assert result.risk_threshold_triggered == "high_risk"


def test_risk_threshold_triggered_is_medium_risk():
    result = make_decision(
        _make_action(),
        _make_policy_result(),
        _make_risk_score(0.6),
        _make_blast_radius(),
    )

    assert result.risk_threshold_triggered == "medium_risk"


def test_risk_threshold_triggered_none_for_policy_block():
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.BLOCK, ["block-rule"]),
        _make_risk_score(0.95),
        _make_blast_radius(),
    )

    assert result.risk_threshold_triggered is None


def test_policy_decision_field_preserved_in_result():
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.WARN, ["warn-rule"]),
        _make_risk_score(0.3),
        _make_blast_radius(),
    )

    assert result.policy_decision == PolicyDecision.WARN


def test_package_exports_decision_engine_symbols():
    from voscus.engine import (  # noqa: PLC0415
        SoftwareBlastRadius,
        DecisionEngineError,
        DecisionResult,
        FinalDecision,
        make_decision,
    )

    assert SoftwareBlastRadius is not None
    assert DecisionEngineError is not None
    assert DecisionResult is not None
    assert FinalDecision is not None
    assert make_decision is not None


# ---------------------------------------------------------------------------
# Section J — Decision vocabulary invariants (ESCALATE canonical)
# ---------------------------------------------------------------------------


def test_final_decision_escalate_value_is_escalate():
    assert FinalDecision.ESCALATE.value == "ESCALATE"


def test_final_decision_alias_serializes_as_escalate():
    # REQUIRE_APPROVAL is a deprecated alias; its .value must equal "ESCALATE",
    # never the old string "REQUIRE_APPROVAL".
    assert FinalDecision.REQUIRE_APPROVAL.value == "ESCALATE"
    assert FinalDecision.REQUIRE_APPROVAL is FinalDecision.ESCALATE


def test_decision_result_includes_policy_version():
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.ALLOW),
        _make_risk_score(0.2),
        _make_blast_radius(),
    )
    assert result.policy_version == "2026.06.09"
    assert result.to_dict()["policy_version"] == "2026.06.09"


def test_require_approval_never_appears_in_public_serialization():
    # No matter which alias is used to create the decision, the serialized
    # output must never contain the string "REQUIRE_APPROVAL".
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.ESCALATE, ["rule-x"]),
        _make_risk_score(0.2),
        _make_blast_radius(),
    )
    serialized = json.dumps(result.to_dict())
    assert "REQUIRE_APPROVAL" not in serialized


# ---------------------------------------------------------------------------
# Section K — Action type engine-level invariants (#12/#13)
# ---------------------------------------------------------------------------


def test_permission_grant_minimum_escalate():
    """permission_grant cannot silently ALLOW even without a matching policy rule."""
    action = _make_action_of_type("permission_grant", "local")
    result = make_decision(
        action,
        _make_policy_result(PolicyDecision.ALLOW),
        _make_risk_score(0.1),
        _make_blast_radius(),
    )
    assert result.decision == FinalDecision.ESCALATE


def test_data_mutate_minimum_escalate():
    """data_mutate cannot silently ALLOW even without a matching policy rule."""
    action = _make_action_of_type("data_mutate", "tenant")
    result = make_decision(
        action,
        _make_policy_result(PolicyDecision.ALLOW),
        _make_risk_score(0.1),
        _make_blast_radius(),
    )
    assert result.decision == FinalDecision.ESCALATE


def test_irreversible_production_data_mutate_blocks():
    """Irreversible production data_mutate is hard-blocked by the engine floor."""
    action = _make_action_of_type("data_mutate", "production", is_reversible=False)
    result = make_decision(
        action,
        _make_policy_result(PolicyDecision.ALLOW),
        _make_risk_score(0.1),
        _make_blast_radius(),
    )
    assert result.decision == FinalDecision.BLOCK


def test_reversible_production_data_mutate_escalates_not_blocks():
    """Reversible production data_mutate gets escalated (not blocked) by the floor."""
    action = _make_action_of_type("data_mutate", "production", is_reversible=True)
    result = make_decision(
        action,
        _make_policy_result(PolicyDecision.ALLOW),
        _make_risk_score(0.1),
        _make_blast_radius(),
    )
    assert result.decision == FinalDecision.ESCALATE


def _make_data_mutate_action(execution_scope: str, environment: str) -> Action:
    """Irreversible data_mutate with a caller-chosen scope and claimed environment."""
    return Action(
        agent_id="test-agent",
        action_type="data_mutate",
        execution_scope=execution_scope,
        target_system="test-system",
        target_resource="test-resource",
        context=ActionContext(goal="Test action", plan=None, environment=environment),
        permissions=ActionPermissions(
            roles=["engineer"], can_override=False, requires_approval=False
        ),
        reversibility=ActionReversibility(
            is_reversible=False, difficulty="irreversible", time_estimate=None
        ),
        payload={},
    )


def test_irreversible_data_mutate_blocks_from_claimed_production_environment():
    """F-04: production derived from context.environment (not just execution_scope) blocks."""
    action = _make_data_mutate_action(execution_scope="repository", environment="production")
    result = make_decision(
        action,
        _make_policy_result(PolicyDecision.ALLOW),
        _make_risk_score(0.1),
        _make_blast_radius(),
    )
    assert result.decision == FinalDecision.BLOCK


def test_irreversible_data_mutate_blocks_from_observed_production_environment():
    """The floor derives production through the shared resolver, honouring the observation."""
    from voscus.engine.connector_observation import ConnectorObservation

    action = _make_data_mutate_action(execution_scope="repository", environment="staging")
    observation = ConnectorObservation(source="test", environment="production")
    result = make_decision(
        action,
        _make_policy_result(PolicyDecision.ALLOW),
        _make_risk_score(0.1),
        _make_blast_radius(),
        observation,
    )
    assert result.decision == FinalDecision.BLOCK


def test_irreversible_data_mutate_non_production_escalates_not_blocks():
    """No production signal from any source → data_mutate floor escalates, does not block."""
    action = _make_data_mutate_action(execution_scope="repository", environment="staging")
    result = make_decision(
        action,
        _make_policy_result(PolicyDecision.ALLOW),
        _make_risk_score(0.1),
        _make_blast_radius(),
    )
    assert result.decision == FinalDecision.ESCALATE


def test_engine_floor_does_not_downgrade_existing_block():
    """A policy-level BLOCK is never downgraded by the floor."""
    action = _make_action_of_type("data_mutate", "local")
    result = make_decision(
        action,
        _make_policy_result(PolicyDecision.BLOCK, ["hard-rule"]),
        _make_risk_score(0.1),
        _make_blast_radius(),
    )
    assert result.decision == FinalDecision.BLOCK


def test_engine_floor_adds_reason_to_decision_result():
    """The floor appends a reason string explaining the invariant that fired."""
    action = _make_action_of_type("permission_grant", "local")
    result = make_decision(
        action,
        _make_policy_result(PolicyDecision.ALLOW),
        _make_risk_score(0.1),
        _make_blast_radius(),
    )
    assert any("permission_grant" in r for r in result.reasons)
    assert any("engine invariant" in r for r in result.reasons)


# ---------------------------------------------------------------------------
# Section L — Worst-case operational risk escalation (M3/M4)
# ---------------------------------------------------------------------------


def test_worst_case_operational_action_escalates_on_risk_alone():
    """Max operational risk (1.0) × weight (0.80) = 0.80 > threshold 0.79 → ESCALATE."""
    from voscus.engine.risk_engine import RISK_ENGINE_WEIGHTS

    # code_write is not in _ACTION_TYPE_ESCALATE_FLOOR, so only the risk threshold drives ESCALATE.
    action = _make_action_of_type("code_write", "production")
    risk = RiskScore(
        security_risk=0.0,
        operational_risk=1.0,
        compliance_risk=0.0,
        financial_risk=0.0,
        weights=RISK_ENGINE_WEIGHTS,
    )
    result = make_decision(
        action,
        _make_policy_result(PolicyDecision.ALLOW),
        risk,
        _make_blast_radius(),
    )
    assert result.decision == FinalDecision.ESCALATE
    assert result.risk_threshold_triggered == "high_risk"


# ---------------------------------------------------------------------------
# Section M — Canonical SoftwareBlastRadius in DecisionResult
# ---------------------------------------------------------------------------


def test_decision_result_stores_software_blast_radius():
    result = make_decision(
        _make_action(),
        _make_policy_result(),
        _make_risk_score(),
        _make_blast_radius(),
    )
    assert isinstance(result.blast_radius, SoftwareBlastRadius)


def test_decision_result_serializes_software_blast_radius_shape():
    result = make_decision(
        _make_action(),
        _make_policy_result(),
        _make_risk_score(),
        _make_blast_radius(),
    )
    d = result.to_dict()["blast_radius"]
    for key in (
        "scope", "affected_systems", "affected_users", "is_reversible",
        "recovery_difficulty", "recovery_time_minutes", "human_summary",
    ):
        assert key in d, f"canonical field {key!r} missing from serialized blast_radius"
    assert "reversible" not in d          # legacy field name must not appear
    assert "affected_resources" not in d  # legacy-only field must not appear


# ---------------------------------------------------------------------------
# DecisionResult.__post_init__ validation (Task 4.7)
# ---------------------------------------------------------------------------


def _valid_decision_result_kwargs() -> dict:
    return {
        "decision": FinalDecision.ALLOW,
        "triggered_rules": (),
        "risk_scores": _make_risk_score(),
        "blast_radius": _make_blast_radius(),
        "explanation": "ok",
        "policy_decision": PolicyDecision.ALLOW,
        "risk_threshold_triggered": None,
        "policy_version": "2026.06.09",
    }


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("decision", "ALLOW"),                       # not a FinalDecision
        ("triggered_rules", "not-a-list"),           # not a list/tuple
        ("triggered_rules", (123,)),                 # item not a string
        ("risk_scores", "not-a-risk-score"),         # not a RiskScore
        ("blast_radius", "not-a-blast-radius"),      # not a SoftwareBlastRadius
        ("explanation", "   "),                      # empty/whitespace
        ("policy_decision", "ALLOW"),                # not a PolicyDecision
        ("risk_threshold_triggered", "bogus"),       # not in the allowed set
        ("payload_scan_stop_reason", "bogus"),       # not in the allowed set
    ],
)
def test_decision_result_rejects_invalid_field(field, value):
    kwargs = _valid_decision_result_kwargs()
    kwargs[field] = value
    with pytest.raises(DecisionEngineError):
        DecisionResult(**kwargs)


# ---------------------------------------------------------------------------
# Chunk 2 (F-02): verified security-signal ESCALATE floor + floor framework
# ---------------------------------------------------------------------------

from voscus.engine.connector_observation import ConnectorObservation  # noqa: E402
from voscus.engine.decision_engine import (  # noqa: E402
    ENGINE_ESCALATE_SIGNALS,
    DecisionReason,
    FloorResult,
    _apply_floors,
)


def _obs(**signals) -> ConnectorObservation:
    return ConnectorObservation(source="test", **signals)


@pytest.mark.parametrize("signal", ["secrets_detected", "ssl_disabled", "permission_escalation"])
def test_security_signal_escalates_allow(signal):
    """Any verified security signal alone upgrades ALLOW -> ESCALATE."""
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.ALLOW),
        _make_risk_score(0.1),
        _make_blast_radius(),
        _obs(**{signal: True}),
    )
    assert result.decision == FinalDecision.ESCALATE
    assert result.risk_threshold_triggered is None
    assert any("verified security signal" in r for r in result.reasons)


@pytest.mark.parametrize("value", [None, False])
def test_security_signal_none_or_false_does_not_escalate(value):
    """None (unknown) and False never fire the security floor."""
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.ALLOW),
        _make_risk_score(0.1),
        _make_blast_radius(),
        _obs(secrets_detected=value, ssl_disabled=value, permission_escalation=value),
    )
    assert result.decision == FinalDecision.ALLOW


def test_security_signal_no_observation_does_not_escalate():
    """Without an observation there is no security floor."""
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.ALLOW),
        _make_risk_score(0.1),
        _make_blast_radius(),
    )
    assert result.decision == FinalDecision.ALLOW


def test_security_signal_upgrades_warn_and_clears_threshold():
    """A medium-risk WARN is upgraded to ESCALATE with the risk threshold cleared."""
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.ALLOW),
        _make_risk_score(0.6),  # medium_risk WARN
        _make_blast_radius(),
        _obs(secrets_detected=True),
    )
    assert result.decision == FinalDecision.ESCALATE
    assert result.risk_threshold_triggered is None


def test_security_signal_does_not_downgrade_policy_block():
    """The security floor never lowers an existing BLOCK."""
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.BLOCK, ["hard-rule"]),
        _make_risk_score(0.1),
        _make_blast_radius(),
        _obs(secrets_detected=True, ssl_disabled=True),
    )
    assert result.decision == FinalDecision.BLOCK


def test_security_floor_reason_lists_exactly_fired_signals():
    """The structured DecisionReason names the source, invariant, and fired fields."""
    _, _, reasons = _apply_floors(
        _make_action(),
        _obs(secrets_detected=True, permission_escalation=True),  # ssl_disabled left None
        FinalDecision.ALLOW,
        None,
    )
    assert len(reasons) == 1
    reason = reasons[0]
    assert isinstance(reason, DecisionReason)
    assert reason.source == "security_signal_floor"
    assert reason.invariant == "verified_security_signal_escalate"
    assert reason.observation_fields == ("secrets_detected", "permission_escalation")


def test_engine_escalate_signals_is_the_sole_definition():
    """ENGINE_ESCALATE_SIGNALS is the single source of the escalate-signal set."""
    assert ENGINE_ESCALATE_SIGNALS == (
        "secrets_detected",
        "ssl_disabled",
        "permission_escalation",
    )
    # Every listed signal, on its own, drives an ESCALATE floor.
    for signal in ENGINE_ESCALATE_SIGNALS:
        floor_decision, _, reasons = _apply_floors(
            _make_action(), _obs(**{signal: True}), FinalDecision.ALLOW, None
        )
        assert floor_decision == FinalDecision.ESCALATE
        assert reasons[0].observation_fields == (signal,)


def test_floor_pipeline_is_monotonic_max_severity():
    """The final decision is the max severity of base and every applicable floor."""
    # data_mutate (ESCALATE floor) + secrets (ESCALATE floor), base ALLOW -> ESCALATE.
    action = _make_action_of_type("data_mutate", "tenant")
    decision, _, _ = _apply_floors(action, _obs(secrets_detected=True), FinalDecision.ALLOW, None)
    assert decision == FinalDecision.ESCALATE
    # Irreversible production data_mutate (BLOCK floor) outranks the security ESCALATE floor.
    block_action = _make_data_mutate_action("production", "production")
    decision2, _, _ = _apply_floors(
        block_action, _obs(secrets_detected=True), FinalDecision.ALLOW, None
    )
    assert decision2 == FinalDecision.BLOCK


def test_security_floor_explanation_names_invariant_not_empty_policy():
    """A security-floor ESCALATE explains itself instead of empty 'due to policy:'."""
    result = make_decision(
        _make_action(),
        _make_policy_result(PolicyDecision.ALLOW),
        _make_risk_score(0.1),
        _make_blast_radius(),
        _obs(ssl_disabled=True),
    )
    assert result.explanation.startswith("Requires approval: engine invariant")
    assert "due to policy" not in result.explanation


def test_action_type_floor_explanation_names_invariant():
    """A pure action-type floor ESCALATE now renders from the invariant record."""
    result = make_decision(
        _make_action_of_type("permission_grant", "local"),
        _make_policy_result(PolicyDecision.ALLOW),
        _make_risk_score(0.1),
        _make_blast_radius(),
    )
    assert result.decision == FinalDecision.ESCALATE
    assert result.explanation == (
        "Requires approval: engine invariant: permission_grant requires minimum ESCALATE"
    )


def test_irreversible_production_data_mutate_block_explanation_from_record():
    """The floor-driven BLOCK explains itself instead of empty 'Blocked by policy:'."""
    result = make_decision(
        _make_data_mutate_action("production", "production"),
        _make_policy_result(PolicyDecision.ALLOW),
        _make_risk_score(0.1),
        _make_blast_radius(),
    )
    assert result.decision == FinalDecision.BLOCK
    assert result.explanation == (
        "Blocked: engine invariant: irreversible production data_mutate requires BLOCK"
    )


def test_floor_result_and_reason_are_frozen():
    """FloorResult/DecisionReason are immutable value records."""
    from dataclasses import FrozenInstanceError as _FrozenInstanceError

    fr = FloorResult(decision=FinalDecision.ESCALATE, reasons=())
    with pytest.raises(_FrozenInstanceError):
        fr.decision = FinalDecision.BLOCK  # type: ignore[misc]
