"""Canonical action evaluation orchestration for Voscus Core."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from voscus.engine.action_schema import Action, validate_action_dict
from voscus.engine.blast_radius import SoftwareBlastRadius, calculate_software_blast_radius
from voscus.engine.connector_observation import ConnectorObservation
from voscus.engine.decision_engine import DecisionResult, make_decision
from voscus.engine.explanation_engine import Explanation, build_explanation
from voscus.engine.policy_engine import (
    PolicyDecision,
    PolicyEvaluationStats,
    PolicySet,
    evaluate_policy,
)
from voscus.engine.provenance import (
    CONNECTOR_OBSERVED,
    UNVERIFIED_INPUT,
    VALID_FACTS_SOURCES,
)
from voscus.engine.risk_engine import calculate_risk_score
from voscus.engine.serialization import JsonSerializable


class EvaluationError(ValueError):
    """Raised when the evaluation orchestrator receives invalid inputs."""


@dataclass(frozen=True, kw_only=True)
class EvaluationContext:
    """Optional evaluation settings and diagnostics collectors."""

    policy_stats: PolicyEvaluationStats | None = None


@dataclass(frozen=True, kw_only=True)
# pylint: disable=abstract-method
class EvaluationResult(JsonSerializable):
    """Full evaluation output containing the decision, blast radius, and rich explanation.

    facts_source records the provenance of the risk-relevant facts behind this
    result (see voscus.engine.provenance). It is supplied by the ingestion path,
    not derived by the engine.
    """

    decision_result: DecisionResult
    blast_radius: SoftwareBlastRadius
    explanation: Explanation
    facts_source: str = UNVERIFIED_INPUT

    def __post_init__(self) -> None:
        if self.facts_source not in VALID_FACTS_SOURCES:
            allowed = ", ".join(sorted(VALID_FACTS_SOURCES))
            raise EvaluationError(
                f"EvaluationResult.facts_source must be one of: {allowed}"
            )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible dictionary merging all three evaluation components."""
        result = self.decision_result.to_dict()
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
    facts_source: str | None = None,
) -> EvaluationResult:
    """Evaluate an action through the canonical policy/risk/blast-radius/explanation pipeline.

    observation: independently derived risk signals from a connector. When provided, its
    fields take precedence over action.payload for all risk and blast-radius calculations.
    Without an observation, engines fall back to action structural fields — never payload.

    facts_source: provenance of the facts behind this evaluation. Cross-validated
    with observation to prevent accidental provenance mismatches through this API
    (this does not make arbitrary in-process code trustworthy — the real boundary
    is the authenticated ingress layer):
      - no observation + omitted            -> defaults to "unverified_input"
      - no observation + "unverified_input" -> accepted (explicit)
      - no observation + "connector_observed" -> EvaluationError
      - observation + omitted               -> EvaluationError (must be explicit)
      - observation + "connector_observed"  -> accepted
      - observation + "unverified_input"    -> EvaluationError

    Raises EvaluationError for invalid policy_set, context, observation, or
    facts_source inputs. Raises ActionValidationError (from _coerce_action) for an
    invalid action dict. All other engine errors propagate unchanged.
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
            f"observation must be a ConnectorObservation instance, "
            f"got {type(observation).__name__!r}"
        )
    if facts_source is not None and facts_source not in VALID_FACTS_SOURCES:
        allowed = ", ".join(sorted(VALID_FACTS_SOURCES))
        raise EvaluationError(f"facts_source must be one of: {allowed}")
    if observation is None:
        if facts_source is None:
            facts_source = UNVERIFIED_INPUT
        elif facts_source != UNVERIFIED_INPUT:
            raise EvaluationError(
                "facts_source 'connector_observed' requires a connector observation"
            )
    else:
        if facts_source is None:
            raise EvaluationError(
                "a connector observation requires explicit facts_source "
                "'connector_observed'"
            )
        if facts_source != CONNECTOR_OBSERVED:
            raise EvaluationError(
                "connector observations require facts_source 'connector_observed'"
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

    decision_result = make_decision(
        normalized_action, policy_result, risk_score, sbr, observation
    )
    explanation = build_explanation(normalized_action, decision_result, sbr)

    return EvaluationResult(
        decision_result=decision_result,
        blast_radius=sbr,
        explanation=explanation,
        facts_source=facts_source,
    )


