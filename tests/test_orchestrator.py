"""Tests for the canonical action evaluation orchestrator."""

import pytest

from tests.factories import (
    make_action,
    make_action_dict,
    make_policy_set,
    make_rule,
)
from voscus.engine.connector_observation import ConnectorObservation
from voscus.engine.explanation_engine import Explanation
from voscus.engine.blast_radius import SoftwareBlastRadius
from voscus.engine.decision_engine import DecisionResult
from voscus.engine.orchestrator import (
    EvaluationContext,
    EvaluationError,
    EvaluationResult,
    _to_legacy_blast_radius,
    evaluate_action,
)
from voscus.engine.policy_engine import PolicyEvaluationStats
from voscus.engine.policy_engine import PolicySet
from voscus.engine.types import FinalDecision


def test_evaluate_action_returns_evaluation_result():
    result = evaluate_action(
        action=make_action_dict(),
        policy_set=make_policy_set(),
    )

    assert isinstance(result, EvaluationResult)
    assert isinstance(result.decision_result, DecisionResult)
    assert isinstance(result.blast_radius, SoftwareBlastRadius)
    assert isinstance(result.explanation, Explanation)


def test_evaluate_action_allows_when_no_policy_or_risk_trigger():
    result = evaluate_action(
        action=make_action_dict(),
        policy_set=make_policy_set(),
    )

    assert result.decision_result.decision == FinalDecision.ALLOW
    assert result.decision_result.triggered_rules == ()


def test_evaluate_action_warns_for_warn_policy():
    policy = make_policy_set(warn=[make_rule(id="warn-code-write")])

    result = evaluate_action(
        action=make_action(),
        policy_set=policy,
    )

    assert result.decision_result.decision == FinalDecision.WARN
    assert result.decision_result.triggered_rules == ("warn-code-write",)


def test_evaluate_action_requires_approval_for_approval_policy():
    policy = make_policy_set(require_approval=[make_rule(id="approval-code-write")])

    result = evaluate_action(
        action=make_action_dict(),
        policy_set=policy,
    )

    assert result.decision_result.decision == FinalDecision.REQUIRE_APPROVAL
    assert result.decision_result.triggered_rules == ("approval-code-write",)


def test_evaluate_action_blocks_for_hard_block_policy():
    policy = make_policy_set(hard_blocks=[make_rule(id="block-code-write")])

    result = evaluate_action(
        action=make_action_dict(),
        policy_set=policy,
    )

    assert result.decision_result.decision == FinalDecision.BLOCK
    assert result.decision_result.triggered_rules == ("block-code-write",)


def test_evaluate_action_rejects_invalid_action_input():
    with pytest.raises(EvaluationError, match="action must be"):
        evaluate_action(
            action="bad-action",  # type: ignore[arg-type]
            policy_set=make_policy_set(),
        )


def test_evaluate_action_rejects_invalid_policy_set_input():
    with pytest.raises(EvaluationError, match="policy_set must be"):
        evaluate_action(
            action=make_action(),
            policy_set="bad-policy",  # type: ignore[arg-type]
        )


def test_evaluate_action_rejects_policy_set_wrong_type():
    with pytest.raises(EvaluationError):
        evaluate_action(
            action=make_action(),
            policy_set=PolicySet,  # type: ignore[arg-type]
        )


def test_evaluation_result_to_dict_includes_all_sections():
    result = evaluate_action(
        action=make_action_dict(),
        policy_set=make_policy_set(),
    )
    d = result.to_dict()

    assert "decision" in d
    assert "triggered_rules" in d
    assert "software_blast_radius" in d
    assert "rich_explanation" in d


def test_evaluation_result_blast_radius_reflects_action():
    action = make_action(
        target_system="github",
        payload={"files_changed": ["services/auth/main.py"]},
    )
    result = evaluate_action(action=action, policy_set=make_policy_set())

    assert "auth" in result.blast_radius.affected_systems


def test_legacy_blast_radius_adapter_preserves_decision_fields():
    # TRUST BOUNDARY: was reading from payload["services"/"users_affected"/"is_reversible"]
    obs = ConnectorObservation(
        source="test",
        services=["api", "worker"],
        users_affected=10,
        is_reversible=False,
    )
    action = make_action(
        target_resource="repo:org/project",
        reversibility={"is_reversible": False, "difficulty": "hard"},
    )
    result = evaluate_action(action=action, policy_set=make_policy_set(), observation=obs)

    legacy = _to_legacy_blast_radius(action, result.blast_radius)

    assert legacy.affected_systems == ["api", "worker"]
    assert legacy.affected_resources == ["repo:org/project"]
    assert legacy.scope == result.blast_radius.scope
    assert legacy.reversible is False
    assert legacy.estimated_users_affected == 10


def test_evaluate_action_rejects_invalid_observation_input():
    with pytest.raises(EvaluationError, match="observation must be"):
        evaluate_action(
            action=make_action(),
            policy_set=make_policy_set(),
            observation="not-an-observation",  # type: ignore[arg-type]
        )


def test_legacy_blast_radius_adapter_preserves_zero_users():
    from voscus.engine.blast_radius import SoftwareBlastRadius

    action = make_action(target_resource="repo:org/project")
    sbr = SoftwareBlastRadius(
        scope="local",
        affected_systems=["github"],
        affected_users=0,
        is_reversible=True,
        recovery_difficulty="trivial",
        recovery_time_minutes=5,
        human_summary="No users affected.",
    )
    legacy = _to_legacy_blast_radius(action, sbr)

    assert legacy.estimated_users_affected == 0


def test_evaluation_result_explanation_has_narrative():
    result = evaluate_action(
        action=make_action(),
        policy_set=make_policy_set(),
    )

    assert result.explanation.narrative
    assert "ALLOW" in result.explanation.narrative


def test_evaluation_result_block_explanation_has_triggered_rule():
    policy = make_policy_set(hard_blocks=[make_rule(id="block-everything")])
    result = evaluate_action(action=make_action(), policy_set=policy)

    assert result.decision_result.decision == FinalDecision.BLOCK
    assert result.explanation.triggered_rule is not None
    assert result.explanation.triggered_rule.id == "block-everything"


def test_evaluate_action_updates_policy_stats_from_context():
    stats = PolicyEvaluationStats()
    context = EvaluationContext(policy_stats=stats)
    policy = make_policy_set(warn=[make_rule(id="warn-code-write")])

    result = evaluate_action(action=make_action(), policy_set=policy, context=context)

    assert result.decision_result.decision == FinalDecision.WARN
    assert stats.rules_evaluated == 1
    assert stats.matched_rules == 1
    assert stats.level_evaluated == "warn"
