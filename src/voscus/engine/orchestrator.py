"""Canonical action evaluation orchestration for Voscus Core."""

from __future__ import annotations

from typing import Any

from voscus.engine.action_schema import Action, validate_action_dict
from voscus.engine.decision_engine import BlastRadius, DecisionResult, make_decision
from voscus.engine.policy_engine import PolicySet, evaluate_policy
from voscus.engine.risk_score import RiskScore


class EvaluationError(ValueError):
    """Raised when the evaluation orchestrator receives invalid inputs."""


def _coerce_action(value: Action | dict[str, Any]) -> Action:
    if isinstance(value, Action):
        return value
    if isinstance(value, dict):
        validate_action_dict(value)
        return Action.from_dict(value)
    raise EvaluationError(f"action must be an Action or dictionary, got {type(value).__name__!r}")


def _coerce_risk_score(value: RiskScore | dict[str, Any]) -> RiskScore:
    if isinstance(value, RiskScore):
        return value
    if isinstance(value, dict):
        return RiskScore.from_dict(value)
    raise EvaluationError(
        f"risk_score must be a RiskScore or dictionary, got {type(value).__name__!r}"
    )


def _coerce_blast_radius(value: BlastRadius | dict[str, Any]) -> BlastRadius:
    if isinstance(value, BlastRadius):
        return value
    if isinstance(value, dict):
        return BlastRadius.from_dict(value)
    raise EvaluationError(
        f"blast_radius must be a BlastRadius or dictionary, got {type(value).__name__!r}"
    )


def evaluate_action(
    *,
    action: Action | dict[str, Any],
    policy_set: PolicySet,
    risk_score: RiskScore | dict[str, Any],
    blast_radius: BlastRadius | dict[str, Any],
) -> DecisionResult:
    """Evaluate an action through the canonical policy/risk/decision pipeline."""
    if not isinstance(policy_set, PolicySet):
        raise EvaluationError(
            f"policy_set must be a PolicySet instance, got {type(policy_set).__name__!r}"
        )
    normalized_action = _coerce_action(action)
    normalized_risk_score = _coerce_risk_score(risk_score)
    normalized_blast_radius = _coerce_blast_radius(blast_radius)
    policy_result = evaluate_policy(normalized_action, policy_set)
    return make_decision(
        normalized_action,
        policy_result,
        normalized_risk_score,
        normalized_blast_radius,
    )
