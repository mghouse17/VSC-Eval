"""Decision engine for Voscus Core.

Combines policy evaluation results, risk scores, and blast radius into a single
deterministic final decision. Does not evaluate policies, calculate risk, or
calculate blast radius — those are the responsibility of their respective engines.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from voscus.domain.environment import production_signals
from voscus.engine.action_schema import Action
from voscus.engine.blast_radius import SoftwareBlastRadius
from voscus.engine.connector_observation import ConnectorObservation
from voscus.engine.policy_engine import PolicyEvaluationResult
from voscus.engine.risk_score import RiskScore
from voscus.engine.serialization import JsonSerializable
from voscus.engine.types import FinalDecision, PolicyDecision

# Phase 0 deterministic-engine version. Incremented whenever decision, risk, or
# blast-radius LOGIC changes (not on every commit). Distinct from action_schema's
# SCHEMA_VERSION, which versions the Action wire format, not the engine's behavior.
# Consumed by voscus.domain_model.decision.Decision.engine_version so every
# canonical Decision records which engine build produced it.
ENGINE_VERSION: str = "0.2.0"

_RISK_THRESHOLD_HIGH: float = 0.79
_RISK_THRESHOLD_MEDIUM: float = 0.50
# Public aliases for the same two thresholds. The leading-underscore names above
# remain the names used internally in this module; these exist so other layers
# (e.g. voscus.domain_model.decision's risk_level bucketing) can reference the
# exact values the engine uses for ESCALATE/WARN thresholds without duplicating
# the magic numbers. Keep these in sync by construction — they are the same
# object, not a copy.
RISK_THRESHOLD_HIGH: float = _RISK_THRESHOLD_HIGH
RISK_THRESHOLD_MEDIUM: float = _RISK_THRESHOLD_MEDIUM
_VALID_RISK_THRESHOLDS: frozenset[str | None] = frozenset({None, "high_risk", "medium_risk"})
_VALID_SCAN_STOP_REASONS: frozenset[str | None] = frozenset(
    {None, "node_limit", "depth_limit", "string_length"}
)
_ACTION_TYPE_ESCALATE_FLOOR: frozenset[str] = frozenset({"permission_grant", "data_mutate"})


class DecisionEngineError(ValueError):
    """Raised when the decision engine receives invalid or incompatible inputs."""


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes,abstract-method
class DecisionResult(JsonSerializable):
    """Final decision combining policy evaluation, risk score, and blast radius."""

    decision: FinalDecision
    triggered_rules: tuple[str, ...]
    risk_scores: RiskScore
    blast_radius: SoftwareBlastRadius
    explanation: str
    policy_decision: PolicyDecision
    risk_threshold_triggered: str | None
    policy_version: str
    payload_scan_stop_reason: str | None = None
    reasons: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.decision, FinalDecision):
            raise DecisionEngineError(
                f"DecisionResult.decision must be a FinalDecision, "
                f"got {type(self.decision).__name__!r}"
            )
        if not isinstance(self.triggered_rules, (list, tuple)):
            raise DecisionEngineError("DecisionResult.triggered_rules must be a list")
        for item in self.triggered_rules:
            if not isinstance(item, str):
                raise DecisionEngineError(
                    "DecisionResult.triggered_rules items must be strings"
                )
        if not isinstance(self.risk_scores, RiskScore):
            raise DecisionEngineError(
                "DecisionResult.risk_scores must be a RiskScore instance"
            )
        if not isinstance(self.blast_radius, SoftwareBlastRadius):
            raise DecisionEngineError(
                "DecisionResult.blast_radius must be a SoftwareBlastRadius instance"
            )
        if not isinstance(self.explanation, str) or not self.explanation.strip():
            raise DecisionEngineError(
                "DecisionResult.explanation must be a non-empty string"
            )
        if not isinstance(self.policy_decision, PolicyDecision):
            raise DecisionEngineError(
                "DecisionResult.policy_decision must be a PolicyDecision"
            )
        if self.risk_threshold_triggered not in _VALID_RISK_THRESHOLDS:
            raise DecisionEngineError(
                f"DecisionResult.risk_threshold_triggered must be None, "
                f"'high_risk', or 'medium_risk', "
                f"got {self.risk_threshold_triggered!r}"
            )
        if self.payload_scan_stop_reason not in _VALID_SCAN_STOP_REASONS:
            raise DecisionEngineError(
                f"DecisionResult.payload_scan_stop_reason must be one of "
                f"{sorted(s for s in _VALID_SCAN_STOP_REASONS if s is not None)!r} or None, "
                f"got {self.payload_scan_stop_reason!r}"
            )
        object.__setattr__(self, "triggered_rules", tuple(self.triggered_rules))
        object.__setattr__(self, "reasons", tuple(self.reasons))

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible dictionary representation.

        Serialization only — there is no from_dict(). Reconstruction goes through make_decision().
        """
        return {
            "decision": self.decision.value,
            "triggered_rules": list(self.triggered_rules),
            "risk_scores": self.risk_scores.to_dict(),
            "blast_radius": self.blast_radius.to_dict(),
            "explanation": self.explanation,
            "policy_decision": self.policy_decision.value,
            "risk_threshold_triggered": self.risk_threshold_triggered,
            "policy_version": self.policy_version,
            "payload_scan_stop_reason": self.payload_scan_stop_reason,
            "reasons": list(self.reasons),
        }


# Verified connector-observation signals that force a minimum ESCALATE. This is
# the single place these signals are defined — new verified escalate-signals are
# added here, not by editing the floor logic below.
ENGINE_ESCALATE_SIGNALS: tuple[str, ...] = (
    "secrets_detected",
    "ssl_disabled",
    "permission_escalation",
)

# Decision severity ordering. Floors are monotonic: a floor may only preserve or
# increase severity, and the final decision is the maximum of the base decision
# and every applicable floor.
_DECISION_SEVERITY: dict[FinalDecision, int] = {
    FinalDecision.ALLOW: 0,
    FinalDecision.WARN: 1,
    FinalDecision.ESCALATE: 2,
    FinalDecision.BLOCK: 3,
}


@dataclass(frozen=True)
class DecisionReason:
    """Structured record of why an engine floor activated.

    source is the floor that raised the decision; invariant is a stable
    identifier; explanation is the human-readable text (rendered into the
    DecisionResult explanation and the string reasons tuple); observation_fields
    lists the connector-observation fields that triggered the floor, if any.
    """

    source: str
    invariant: str
    explanation: str
    observation_fields: tuple[str, ...] = ()


@dataclass(frozen=True)
class FloorResult:
    """The minimum decision severity a floor requires, plus its structured reasons."""

    decision: FinalDecision
    reasons: tuple[DecisionReason, ...]


def _action_type_floor(action: Action, observation: ConnectorObservation | None) -> FloorResult:
    """Engine invariants keyed on the action type.

    Irreversible production data_mutate requires BLOCK; permission_grant and
    data_mutate otherwise require a minimum of ESCALATE. Production is derived
    only through the canonical shared resolver (voscus.domain.environment), so
    this floor and risk scoring can never disagree on "production".
    """
    is_production = production_signals(
        execution_scope=action.execution_scope,
        observed_environment=observation.environment if observation is not None else None,
        claimed_environment=action.context.environment,
    ).is_production
    if (
        action.action_type == "data_mutate"
        and is_production
        and not action.reversibility.is_reversible
    ):
        return FloorResult(
            decision=FinalDecision.BLOCK,
            reasons=(
                DecisionReason(
                    source="action_type_floor",
                    invariant="irreversible_production_data_mutate_block",
                    explanation=(
                        "engine invariant: irreversible production data_mutate requires BLOCK"
                    ),
                ),
            ),
        )
    if action.action_type in _ACTION_TYPE_ESCALATE_FLOOR:
        return FloorResult(
            decision=FinalDecision.ESCALATE,
            reasons=(
                DecisionReason(
                    source="action_type_floor",
                    invariant=f"{action.action_type}_minimum_escalate",
                    explanation=(
                        f"engine invariant: {action.action_type} requires minimum ESCALATE"
                    ),
                ),
            ),
        )
    return FloorResult(decision=FinalDecision.ALLOW, reasons=())


def _security_signal_floor(
    action: Action,  # pylint: disable=unused-argument
    observation: ConnectorObservation | None,
) -> FloorResult:
    """Any connector-verified security signal forces a minimum of ESCALATE.

    Only boolean True fires each signal (None/unknown and False do not), matching
    calculate_security_risk. Signals come exclusively from the trusted
    ConnectorObservation, never from agent-supplied payload.
    """
    if observation is None:
        return FloorResult(decision=FinalDecision.ALLOW, reasons=())
    fired = tuple(
        field for field in ENGINE_ESCALATE_SIGNALS if getattr(observation, field) is True
    )
    if not fired:
        return FloorResult(decision=FinalDecision.ALLOW, reasons=())
    return FloorResult(
        decision=FinalDecision.ESCALATE,
        reasons=(
            DecisionReason(
                source="security_signal_floor",
                invariant="verified_security_signal_escalate",
                explanation=(
                    "engine invariant: verified security signal(s) require minimum ESCALATE: "
                    + ", ".join(fired)
                ),
                observation_fields=fired,
            ),
        ),
    )


# Registered engine floors, evaluated in order. Each may only preserve or raise
# the decision severity. New engine invariants are added here.
_FLOORS: tuple[Callable[[Action, ConnectorObservation | None], FloorResult], ...] = (
    _action_type_floor,
    _security_signal_floor,
)


def _apply_floors(
    action: Action,
    observation: ConnectorObservation | None,
    base_decision: FinalDecision,
    base_threshold: str | None,
) -> tuple[FinalDecision, str | None, tuple[DecisionReason, ...]]:
    """Fold the monotonic floor pipeline over the base decision.

    A floor contributes its reasons only when it strictly raises the running
    decision (so a floor that merely restates an already-higher severity adds
    nothing). When any floor raises the decision, the risk threshold is cleared —
    the outcome is floor-driven, not risk-threshold-driven.
    """
    final = base_decision
    threshold = base_threshold
    collected: list[DecisionReason] = []
    for floor in _FLOORS:
        result = floor(action, observation)
        if _DECISION_SEVERITY[result.decision] > _DECISION_SEVERITY[final]:
            final = result.decision
            threshold = None
            collected.extend(result.reasons)
    return final, threshold, tuple(collected)


def _build_explanation(  # pylint: disable=too-many-return-statements
    final: FinalDecision,
    triggered_rules: tuple[str, ...],
    overall_risk: float,
    threshold: str | None,
    floor_reasons: tuple[DecisionReason, ...] = (),
) -> str:
    """Build a deterministic human-readable explanation, rendered from records.

    Policy-driven and risk-threshold explanations are unchanged. A floor-driven
    decision with no matching policy rule renders from the floor reasons rather
    than emitting an empty "due to policy:" string.
    """
    ids = ", ".join(triggered_rules)
    floor_text = "; ".join(reason.explanation for reason in floor_reasons)
    if final == FinalDecision.BLOCK:
        if not triggered_rules and floor_reasons:
            return f"Blocked: {floor_text}"
        return f"Blocked by policy: {ids}"
    if final == FinalDecision.ESCALATE:
        if threshold == "high_risk":
            return (
                f"Requires approval because overall risk {overall_risk:.3f} "
                f"exceeds {_RISK_THRESHOLD_HIGH:.2f}"
            )
        if not triggered_rules and floor_reasons:
            return f"Requires approval: {floor_text}"
        return f"Requires approval due to policy: {ids}"
    if final == FinalDecision.WARN:
        if threshold == "medium_risk":
            return (
                f"Warning because overall risk {overall_risk:.3f} "
                f"exceeds {_RISK_THRESHOLD_MEDIUM:.2f}"
            )
        return f"Warning due to policy: {ids}"
    return "Allowed because no blocking policy matched and overall risk is within threshold"


def make_decision(
    action: Action,
    policy_result: PolicyEvaluationResult,
    risk_score: RiskScore,
    blast_radius: SoftwareBlastRadius,
    observation: ConnectorObservation | None = None,
) -> DecisionResult:
    """Combine a policy evaluation result, risk score, and blast radius into a final decision.

    Priority order:
      1. Policy BLOCK          → FinalDecision.BLOCK
      2. Policy ESCALATE       → FinalDecision.ESCALATE
      3. overall_risk > 0.79   → FinalDecision.ESCALATE
      4. overall_risk > 0.50   → FinalDecision.WARN
      5. overall_risk <= 0.50  → FinalDecision.ALLOW (or WARN if policy was WARN)

    The action-type floors run last. The irreversible production data_mutate BLOCK
    floor derives "production" through the canonical shared resolver, so it honours
    the connector observation when one is supplied (defaults to None — the same
    production signals available to the risk engine).

    Raises DecisionEngineError if any argument is not of the expected type.
    Does not evaluate policies, calculate risk scores, or calculate blast radius.
    """
    if not isinstance(action, Action):
        raise DecisionEngineError(
            f"action must be an Action instance, got {type(action).__name__!r}"
        )
    if not isinstance(policy_result, PolicyEvaluationResult):
        raise DecisionEngineError(
            f"policy_result must be a PolicyEvaluationResult instance, "
            f"got {type(policy_result).__name__!r}"
        )
    if not isinstance(risk_score, RiskScore):
        raise DecisionEngineError(
            f"risk_score must be a RiskScore instance, got {type(risk_score).__name__!r}"
        )
    if not isinstance(blast_radius, SoftwareBlastRadius):
        raise DecisionEngineError(
            f"blast_radius must be a SoftwareBlastRadius instance, "
            f"got {type(blast_radius).__name__!r}"
        )

    policy_decision = policy_result.decision
    triggered_rules = policy_result.matched_rules
    overall_risk = risk_score.overall_risk

    if policy_decision == PolicyDecision.BLOCK:
        final = FinalDecision.BLOCK
        threshold: str | None = None
    elif policy_decision == PolicyDecision.ESCALATE:
        final = FinalDecision.ESCALATE
        threshold = None
    elif overall_risk > _RISK_THRESHOLD_HIGH:
        final = FinalDecision.ESCALATE
        threshold = "high_risk"
    elif overall_risk > _RISK_THRESHOLD_MEDIUM:
        final = FinalDecision.WARN
        threshold = "medium_risk"
    else:
        is_policy_warn = policy_decision == PolicyDecision.WARN
        final = FinalDecision.WARN if is_policy_warn else FinalDecision.ALLOW
        threshold = None

    final, threshold, floor_reasons = _apply_floors(action, observation, final, threshold)
    explanation = _build_explanation(
        final, triggered_rules, overall_risk, threshold, floor_reasons
    )
    all_reasons = tuple(policy_result.reasons) + tuple(r.explanation for r in floor_reasons)

    return DecisionResult(
        decision=final,
        triggered_rules=triggered_rules,
        risk_scores=risk_score,
        blast_radius=blast_radius,
        explanation=explanation,
        policy_decision=policy_decision,
        risk_threshold_triggered=threshold,
        policy_version=policy_result.policy_version,
        payload_scan_stop_reason=policy_result.payload_scan_stop_reason,
        reasons=all_reasons,
    )
