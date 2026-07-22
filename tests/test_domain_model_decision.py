"""Model validation tests for the canonical Decision, including
from_evaluation() construction from a real Phase 0 EvaluationResult."""

from __future__ import annotations

import pytest

from tests.factories import make_action, make_policy_set
from tests.factories_domain_model import make_decision, make_escalate_decision
from voscus.domain_model.decision import Decision, DecisionValidationError, risk_level_for_score
from voscus.domain_model.enums import DecisionOutcome
from voscus.engine.decision_engine import ENGINE_VERSION
from voscus.engine.orchestrator import evaluate_action
from voscus.engine.policy_engine import PolicyRule


def test_minimum_valid_record():
    d = make_decision()
    assert d.outcome == DecisionOutcome.ALLOW
    assert d.requires_approval is False


def test_full_valid_record():
    d = make_escalate_decision(
        policy_id="pol-1", evidence={"risk_scores": {}}, metadata={"m": 1},
        approval_requirements={"minimum_approvals": 1},
    )
    assert d.outcome == DecisionOutcome.ESCALATE
    assert d.requires_approval is True


def test_missing_required_field():
    with pytest.raises(TypeError):
        Decision(outcome=DecisionOutcome.ALLOW)


@pytest.mark.parametrize("bad_id", ["", "not-a-uuid", 123])
def test_invalid_identifier_rejected(bad_id):
    with pytest.raises(DecisionValidationError):
        make_decision(action_id=bad_id)


def test_invalid_outcome_enum_rejected():
    with pytest.raises(DecisionValidationError):
        make_decision(outcome="MAYBE")


def test_invalid_timestamp_rejected():
    with pytest.raises(DecisionValidationError):
        make_decision(evaluated_at="not-a-timestamp")


def test_risk_score_out_of_range_rejected():
    with pytest.raises(DecisionValidationError):
        make_decision(risk_score=1.5, risk_level="high")


def test_risk_level_inconsistent_with_risk_score_rejected():
    with pytest.raises(DecisionValidationError):
        make_decision(risk_score=0.1, risk_level="high")


@pytest.mark.parametrize(
    "score,expected", [(0.0, "low"), (0.50, "low"), (0.51, "medium"), (0.79, "medium"), (0.80, "high"), (1.0, "high")]
)
def test_risk_level_bucketing_matches_engine_thresholds(score, expected):
    assert risk_level_for_score(score) == expected


def test_requires_approval_must_match_escalate_outcome():
    with pytest.raises(DecisionValidationError):
        make_decision(outcome="ESCALATE", requires_approval=False)
    with pytest.raises(DecisionValidationError):
        make_decision(outcome="ALLOW", requires_approval=True)


def test_unexpected_field_rejected_in_from_dict():
    data = make_decision().to_dict()
    data["unexpected_field"] = "boom"
    with pytest.raises(DecisionValidationError):
        Decision.from_dict(data)


def test_invalid_evidence_rejected():
    with pytest.raises(DecisionValidationError):
        make_decision(evidence="not-a-dict")


def test_serialization_round_trip():
    d = make_escalate_decision(evidence={"risk_scores": {"overall_risk": 0.9}})
    restored = Decision.from_dict(d.to_dict())
    assert restored.to_dict() == d.to_dict()


def test_schema_version_mismatch_rejected():
    with pytest.raises(DecisionValidationError):
        make_decision(schema_version="7.0")


def test_reason_codes_must_be_strings():
    with pytest.raises(DecisionValidationError):
        make_decision(reason_codes=[1, 2, 3])


# --- from_evaluation() — built from a REAL engine evaluation --------------


def test_from_evaluation_allow():
    action = make_action()
    policy_set = make_policy_set()
    result = evaluate_action(action=action, policy_set=policy_set)
    d = Decision.from_evaluation(action_id=str(action.id), evaluation=result)
    assert d.outcome.value == result.decision_result.decision.value
    assert d.risk_score == result.decision_result.risk_scores.overall_risk
    assert d.policy_version == result.decision_result.policy_version
    assert d.engine_version == ENGINE_VERSION
    assert d.evidence["risk_scores"] == result.decision_result.risk_scores.to_dict()


def test_from_evaluation_escalate_sets_requires_approval():
    rule = PolicyRule(id="force-escalate", conditions={"action_type": "permission_grant"}, reason="test", description=None)
    policy_set = make_policy_set(require_approval=(rule,))
    action = make_action(action_type="permission_grant")
    result = evaluate_action(action=action, policy_set=policy_set)
    d = Decision.from_evaluation(action_id=str(action.id), evaluation=result)
    assert d.outcome == DecisionOutcome.ESCALATE
    assert d.requires_approval is True


def test_from_evaluation_rejects_non_evaluation_result():
    with pytest.raises(DecisionValidationError):
        Decision.from_evaluation(action_id="x", evaluation={"not": "a result"})
