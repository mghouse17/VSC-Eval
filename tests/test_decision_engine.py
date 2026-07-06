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
from voscus.engine.decision_engine import (
    BlastRadius,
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


def _make_blast_radius(**overrides) -> BlastRadius:
    defaults = {
        "affected_systems": ["github"],
        "affected_resources": ["repo:org/project"],
        "scope": "repository",
        "reversible": True,
    }
    defaults.update(overrides)
    return BlastRadius(**defaults)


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
# Section A — BlastRadius construction and validation
# ---------------------------------------------------------------------------


def test_valid_blast_radius_creation():
    br = _make_blast_radius()

    assert br.affected_systems == ["github"]
    assert br.affected_resources == ["repo:org/project"]
    assert br.scope == "repository"
    assert br.reversible is True
    assert br.estimated_users_affected is None


def test_blast_radius_estimated_users_present():
    br = _make_blast_radius(estimated_users_affected=500)

    assert br.estimated_users_affected == 500


def test_blast_radius_is_frozen():
    br = _make_blast_radius()

    with pytest.raises(FrozenInstanceError):
        br.scope = "global"  # type: ignore[misc]


def test_blast_radius_affected_systems_not_list_raises():
    with pytest.raises(DecisionEngineError, match="must be a list"):
        BlastRadius(
            affected_systems="github",  # type: ignore[arg-type]
            affected_resources=["repo:org/project"],
            scope="repository",
            reversible=True,
        )


def test_blast_radius_affected_systems_empty_string_raises():
    with pytest.raises(DecisionEngineError, match="non-empty string"):
        BlastRadius(
            affected_systems=["github", ""],
            affected_resources=["repo:org/project"],
            scope="repository",
            reversible=True,
        )


def test_blast_radius_affected_resources_not_list_raises():
    with pytest.raises(DecisionEngineError, match="must be a list"):
        BlastRadius(
            affected_systems=["github"],
            affected_resources="repo:org/project",  # type: ignore[arg-type]
            scope="repository",
            reversible=True,
        )


def test_blast_radius_affected_resources_non_string_item_raises():
    with pytest.raises(DecisionEngineError, match="non-empty string"):
        BlastRadius(
            affected_systems=["github"],
            affected_resources=[123],  # type: ignore[list-item]
            scope="repository",
            reversible=True,
        )


def test_blast_radius_empty_scope_raises():
    with pytest.raises(DecisionEngineError, match="non-empty string"):
        BlastRadius(
            affected_systems=["github"],
            affected_resources=["repo:org/project"],
            scope="   ",
            reversible=True,
        )


def test_blast_radius_reversible_must_be_bool():
    with pytest.raises(DecisionEngineError, match="bool"):
        BlastRadius(
            affected_systems=["github"],
            affected_resources=["repo:org/project"],
            scope="repository",
            reversible="yes",  # type: ignore[arg-type]
        )


def test_blast_radius_bool_estimated_users_raises():
    with pytest.raises(DecisionEngineError, match="bool"):
        BlastRadius(
            affected_systems=["github"],
            affected_resources=["repo:org/project"],
            scope="repository",
            reversible=True,
            estimated_users_affected=True,  # type: ignore[arg-type]
        )


def test_blast_radius_negative_estimated_users_raises():
    with pytest.raises(DecisionEngineError, match=">= 0"):
        _make_blast_radius(estimated_users_affected=-1)


def test_blast_radius_non_int_estimated_users_raises():
    with pytest.raises(DecisionEngineError, match="must be an int"):
        _make_blast_radius(estimated_users_affected=3.5)  # type: ignore[arg-type]


def test_blast_radius_empty_affected_systems_raises():
    with pytest.raises(DecisionEngineError, match="must not be empty"):
        BlastRadius(
            affected_systems=[],
            affected_resources=["repo:org/project"],
            scope="repository",
            reversible=True,
        )


def test_blast_radius_from_dict_string_reversible_raises():
    data = {
        "affected_systems": ["github"],
        "affected_resources": ["repo:org/project"],
        "scope": "repository",
        "reversible": "true",
        "estimated_users_affected": None,
    }
    with pytest.raises(DecisionEngineError, match="reversible must be a bool"):
        BlastRadius.from_dict(data)


# ---------------------------------------------------------------------------
# Section B — BlastRadius serialization
# ---------------------------------------------------------------------------


def test_blast_radius_to_dict_round_trip():
    br = _make_blast_radius(estimated_users_affected=100)

    recovered = BlastRadius.from_dict(br.to_dict())

    assert recovered == br


def test_blast_radius_from_dict_rejects_non_dict():
    with pytest.raises(DecisionEngineError, match="BlastRadius must be a dictionary"):
        BlastRadius.from_dict("bad")  # type: ignore[arg-type]


def test_blast_radius_from_dict_rejects_missing_key():
    data = {
        "affected_systems": ["github"],
        "affected_resources": ["repo:org/project"],
        "scope": "repository",
    }

    with pytest.raises(DecisionEngineError, match="Missing required BlastRadius field"):
        BlastRadius.from_dict(data)


def test_blast_radius_from_dict_rejects_unknown_key():
    data = _make_blast_radius().to_dict()
    data["extra"] = "not allowed"

    with pytest.raises(DecisionEngineError, match="Unknown BlastRadius field"):
        BlastRadius.from_dict(data)


def test_blast_radius_from_dict_rejects_invalid_nested_shape():
    data = _make_blast_radius().to_dict()
    data["affected_systems"] = ["github", None]

    with pytest.raises(DecisionEngineError, match="affected_systems"):
        BlastRadius.from_dict(data)


def test_blast_radius_estimated_users_none_serializes():
    d = _make_blast_radius().to_dict()

    assert d["estimated_users_affected"] is None
    assert json.dumps(d)  # must be JSON-serializable


def test_blast_radius_to_dict_is_json_serializable():
    d = _make_blast_radius(estimated_users_affected=42).to_dict()

    assert json.loads(json.dumps(d)) == d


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
    with pytest.raises(DecisionEngineError, match="BlastRadius"):
        make_decision(
            _make_action(),
            _make_policy_result(),
            _make_risk_score(),
            {"scope": "repository"},  # type: ignore[arg-type]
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
    br = _make_blast_radius(estimated_users_affected=250)
    result = make_decision(
        _make_action(),
        _make_policy_result(),
        _make_risk_score(0.2),
        br,
    )

    d = result.to_dict()

    assert d["blast_radius"]["estimated_users_affected"] == 250
    assert d["blast_radius"]["scope"] == "repository"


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
        BlastRadius,
        DecisionEngineError,
        DecisionResult,
        FinalDecision,
        make_decision,
    )

    assert BlastRadius is not None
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
