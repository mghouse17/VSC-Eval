"""Canonical action evaluation orchestration for Voscus Core."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from voscus.engine.action_schema import Action, validate_action_dict
from voscus.engine.blast_radius import SoftwareBlastRadius, calculate_software_blast_radius
from voscus.engine.connector_observation import ConnectorObservation
from voscus.engine.decision_engine import BlastRadius, DecisionResult, make_decision
from voscus.engine.explanation_engine import Explanation, build_explanation
from voscus.engine.policy_engine import (
    PolicyDecision,
    PolicyEvaluationStats,
    PolicySet,
    evaluate_policy,
)
from voscus.engine.risk_engine import calculate_risk_score
from voscus.engine.serialization import JsonSerializable
from voscus.engine.types import FactsSource


class EvaluationError(ValueError):
    """Raised when the evaluation orchestrator receives invalid inputs."""


@dataclass(frozen=True, kw_only=True)
class EvaluationContext:
    """Optional evaluation settings and diagnostics collectors."""

    policy_stats: PolicyEvaluationStats | None = None


@dataclass(frozen=True, kw_only=True)
# pylint: disable=abstract-method
class EvaluationResult(JsonSerializable):
    """Full evaluation output containing the decision, blast radius, rich explanation, and provenance."""

    decision_result: DecisionResult
    blast_radius: SoftwareBlastRadius
    explanation: Explanation
    facts_source: FactsSource

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible dictionary merging all evaluation components."""
        result = self.decision_result.to_dict()
        result["software_blast_radius"] = self.blast_radius.to_dict()
        result["rich_explanation"] = self.explanation.to_dict()
        result["facts_source"] = self.facts_source
        return result


def _coerce_action(value: Action | dict[str, Any]) -> Action:
    if isinstance(value, Action):
        return value
    if isinstance(value, dict):
        validate_action_dict(value)
        return Action.from_dict(value)
    raise EvaluationError(f"action must be an Action or dictionary, got {type(value).__name__!r}")


def evaluate_action(
    *,
    action: Action | dict[str, Any],
    policy_set: PolicySet,
    context: EvaluationContext | None = None,
    observation: ConnectorObservation | None = None,
) -> EvaluationResult:
    """Evaluate an action through the canonical policy/risk/blast-radius/explanation pipeline.

    observation: independently derived risk signals from a connector. When provided, its
    fields take precedence over action.payload for all risk and blast-radius calculations.
    Without an observation, engines fall back to action structural fields — never payload.

    Raises EvaluationError for invalid policy_set, context, or observation inputs.
    Raises ActionValidationError (from _coerce_action) for an invalid action dict.
    All other engine errors (BlastRadiusError, RiskEngineError, etc.) propagate unchanged.
    """
    if not isinstance(policy_set, PolicySet):
        raise EvaluationError(
            f"policy_set must be a PolicySet instance, got {type(policy_set).__name__!r}"
        )
    if context is not None and not isinstance(context, EvaluationContext):
        raise EvaluationError(
            f"context must be an EvaluationContext instance, got {type(context).__name__!r}"
        )
    if observation is not None and not isinstance(observation, ConnectorObservation):
        raise EvaluationError(
            f"observation must be a ConnectorObservation instance, got {type(observation).__name__!r}"
        )
    normalized_action = _coerce_action(action)

    sbr = calculate_software_blast_radius(normalized_action, observation)
    policy_result = evaluate_policy(
        normalized_action,
        policy_set,
        stats=context.policy_stats if context is not None else None,
    )

    policy_violation = policy_result.decision != PolicyDecision.ALLOW
    risk_score = calculate_risk_score(
        normalized_action,
        policy_violation=policy_violation,
        services_affected=len(sbr.affected_systems),
        users_affected=sbr.affected_users,
        observation=observation,
    )

    legacy_blast = _to_legacy_blast_radius(normalized_action, sbr)

    decision_result = make_decision(normalized_action, policy_result, risk_score, legacy_blast)
    explanation = build_explanation(normalized_action, decision_result, sbr)

    facts_source = (
        FactsSource.CONNECTOR_OBSERVED if observation is not None else FactsSource.AGENT_DECLARED
    )
    return EvaluationResult(
        decision_result=decision_result,
        blast_radius=sbr,
        explanation=explanation,
        facts_source=facts_source,
    )


def _to_legacy_blast_radius(action: Action, blast_radius: SoftwareBlastRadius) -> BlastRadius:
    """Adapt SoftwareBlastRadius to the legacy DecisionEngine BlastRadius input."""
    return BlastRadius(
        affected_systems=blast_radius.affected_systems,
        affected_resources=[action.target_resource],
        scope=blast_radius.scope,
        reversible=blast_radius.is_reversible,
        estimated_users_affected=blast_radius.affected_users,
    )
