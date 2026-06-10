"""Tests for the canonical action evaluation orchestrator."""

import pytest

from tests.factories import (
    make_action,
    make_action_dict,
    make_blast_radius,
    make_blast_radius_dict,
    make_policy_set,
    make_risk_score,
    make_risk_score_dict,
    make_rule,
)
from voscus.engine.orchestrator import EvaluationError, evaluate_action
from voscus.engine.policy_engine import PolicySet
from voscus.engine.types import FinalDecision


def test_evaluate_action_allows_when_no_policy_or_risk_trigger():
    result = evaluate_action(
        action=make_action_dict(),
        policy_set=make_policy_set(),
        risk_score=make_risk_score_dict(0.1),
        blast_radius=make_blast_radius_dict(),
    )

    assert result.decision == FinalDecision.ALLOW
    assert result.triggered_rules == []


def test_evaluate_action_warns_for_warn_policy():
    policy = make_policy_set(warn=[make_rule(id="warn-code-write")])

    result = evaluate_action(
        action=make_action(),
        policy_set=policy,
        risk_score=make_risk_score(),
        blast_radius=make_blast_radius(),
    )

    assert result.decision == FinalDecision.WARN
    assert result.triggered_rules == ["warn-code-write"]


def test_evaluate_action_requires_approval_for_approval_policy():
    policy = make_policy_set(require_approval=[make_rule(id="approval-code-write")])

    result = evaluate_action(
        action=make_action_dict(),
        policy_set=policy,
        risk_score=make_risk_score_dict(),
        blast_radius=make_blast_radius_dict(),
    )

    assert result.decision == FinalDecision.REQUIRE_APPROVAL
    assert result.triggered_rules == ["approval-code-write"]


def test_evaluate_action_blocks_for_hard_block_policy():
    policy = make_policy_set(hard_blocks=[make_rule(id="block-code-write")])

    result = evaluate_action(
        action=make_action_dict(),
        policy_set=policy,
        risk_score=make_risk_score_dict(),
        blast_radius=make_blast_radius_dict(),
    )

    assert result.decision == FinalDecision.BLOCK
    assert result.triggered_rules == ["block-code-write"]


def test_evaluate_action_rejects_invalid_action_input():
    with pytest.raises(EvaluationError, match="action must be"):
        evaluate_action(
            action="bad-action",  # type: ignore[arg-type]
            policy_set=make_policy_set(),
            risk_score=make_risk_score(),
            blast_radius=make_blast_radius(),
        )


def test_evaluate_action_rejects_invalid_risk_score_input():
    with pytest.raises(EvaluationError, match="risk_score must be"):
        evaluate_action(
            action=make_action(),
            policy_set=make_policy_set(),
            risk_score="bad-risk",  # type: ignore[arg-type]
            blast_radius=make_blast_radius(),
        )


def test_evaluate_action_rejects_invalid_blast_radius_input():
    with pytest.raises(EvaluationError, match="blast_radius must be"):
        evaluate_action(
            action=make_action(),
            policy_set=make_policy_set(),
            risk_score=make_risk_score(),
            blast_radius="bad-blast-radius",  # type: ignore[arg-type]
        )


def test_evaluate_action_rejects_invalid_policy_set_input():
    with pytest.raises(EvaluationError, match="policy_set must be"):
        evaluate_action(
            action=make_action(),
            policy_set="bad-policy",  # type: ignore[arg-type]
            risk_score=make_risk_score(),
            blast_radius=make_blast_radius(),
        )


def test_evaluate_action_rejects_policy_set_without_required_type():
    with pytest.raises(EvaluationError):
        evaluate_action(
            action=make_action(),
            policy_set=PolicySet,  # type: ignore[arg-type]
            risk_score=make_risk_score(),
            blast_radius=make_blast_radius(),
        )
