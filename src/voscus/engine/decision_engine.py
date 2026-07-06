"""Decision engine for Voscus Core.

Combines policy evaluation results, risk scores, and blast radius into a single
deterministic final decision. Does not evaluate policies, calculate risk, or
calculate blast radius — those are the responsibility of their respective engines.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from voscus.engine.action_schema import Action
from voscus.engine.policy_engine import PolicyEvaluationResult
from voscus.engine.risk_score import RiskScore
from voscus.engine.serialization import JsonSerializable
from voscus.engine.types import FinalDecision, PolicyDecision
from voscus.engine.validation import (
    ensure_mapping,
    reject_unknown_keys,
    require_keys,
    validate_non_negative_int,
)

_RISK_THRESHOLD_HIGH: float = 0.79
_RISK_THRESHOLD_MEDIUM: float = 0.50
_VALID_RISK_THRESHOLDS: frozenset[str | None] = frozenset({None, "high_risk", "medium_risk"})
_ACTION_TYPE_ESCALATE_FLOOR: frozenset[str] = frozenset({"permission_grant", "data_mutate"})
_BLAST_RADIUS_FIELDS = frozenset(
    {"affected_systems", "affected_resources", "scope", "reversible", "estimated_users_affected"}
)


class DecisionEngineError(ValueError):
    """Raised when the decision engine receives invalid or incompatible inputs."""


def _validate_string_list(full_field_name: str, items: Any) -> None:
    """Raise DecisionEngineError if items is not a non-empty list of non-empty strings."""
    if not isinstance(items, list):
        raise DecisionEngineError(f"{full_field_name} must be a list")
    if not items:
        raise DecisionEngineError(f"{full_field_name} must not be empty")
    for i, item in enumerate(items):
        if not isinstance(item, str) or not item.strip():
            raise DecisionEngineError(
                f"{full_field_name}[{i}] must be a non-empty string"
            )


@dataclass(frozen=True, kw_only=True)
class BlastRadius(JsonSerializable):
    """Describes the scope and potential impact of an action if executed."""

    affected_systems: list[str]
    affected_resources: list[str]
    scope: str
    reversible: bool
    estimated_users_affected: int | None = None

    def __post_init__(self) -> None:
        _validate_string_list("BlastRadius.affected_systems", self.affected_systems)
        _validate_string_list("BlastRadius.affected_resources", self.affected_resources)
        if not isinstance(self.scope, str) or not self.scope.strip():
            raise DecisionEngineError("BlastRadius.scope must be a non-empty string")
        if not isinstance(self.reversible, bool):
            raise DecisionEngineError("BlastRadius.reversible must be a bool")
        if self.estimated_users_affected is not None:
            validate_non_negative_int(
                "BlastRadius.estimated_users_affected",
                self.estimated_users_affected,
                DecisionEngineError,
            )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible dictionary representation."""
        return {
            "affected_systems": list(self.affected_systems),
            "affected_resources": list(self.affected_resources),
            "scope": self.scope,
            "reversible": self.reversible,
            "estimated_users_affected": self.estimated_users_affected,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> BlastRadius:
        """Construct a BlastRadius from a plain dictionary."""
        ensure_mapping("BlastRadius", data, DecisionEngineError)
        require_keys(
            data,
            ("affected_systems", "affected_resources", "scope", "reversible"),
            "BlastRadius",
            DecisionEngineError,
        )
        reject_unknown_keys(data, _BLAST_RADIUS_FIELDS, "BlastRadius", DecisionEngineError)
        return cls(
            affected_systems=data["affected_systems"],
            affected_resources=data["affected_resources"],
            scope=data["scope"],
            reversible=data["reversible"],
            estimated_users_affected=data.get("estimated_users_affected"),
        )


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes,abstract-method
class DecisionResult(JsonSerializable):
    """Final decision combining policy evaluation, risk score, and blast radius."""

    decision: FinalDecision
    triggered_rules: tuple[str, ...]
    risk_scores: RiskScore
    blast_radius: BlastRadius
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
        if not isinstance(self.blast_radius, BlastRadius):
            raise DecisionEngineError(
                "DecisionResult.blast_radius must be a BlastRadius instance"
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
                f"DecisionResult.risk_threshold_triggered must be None, 'high_risk', or 'medium_risk', "
                f"got {self.risk_threshold_triggered!r}"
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


def _build_explanation(
    final: FinalDecision,
    triggered_rules: list[str],
    overall_risk: float,
    threshold: str | None,
) -> str:
    """Build a deterministic human-readable explanation for the decision."""
    ids = ", ".join(triggered_rules)
    if final == FinalDecision.BLOCK:
        return f"Blocked by policy: {ids}"
    if final == FinalDecision.ESCALATE:
        if threshold == "high_risk":
            return (
                f"Requires approval because overall risk {overall_risk:.3f} "
                f"exceeds {_RISK_THRESHOLD_HIGH:.2f}"
            )
        return f"Requires approval due to policy: {ids}"
    if final == FinalDecision.WARN:
        if threshold == "medium_risk":
            return (
                f"Warning because overall risk {overall_risk:.3f} "
                f"exceeds {_RISK_THRESHOLD_MEDIUM:.2f}"
            )
        return f"Warning due to policy: {ids}"
    return "Allowed because no blocking policy matched and overall risk is within threshold"


def _apply_action_type_floor(
    action: Action,
    final: FinalDecision,
    threshold: str | None,
) -> tuple[FinalDecision, str | None, str | None]:
    floor_reason: str | None = None

    if action.action_type in _ACTION_TYPE_ESCALATE_FLOOR:
        if final in (FinalDecision.ALLOW, FinalDecision.WARN):
            final = FinalDecision.ESCALATE
            threshold = None
            floor_reason = f"engine invariant: {action.action_type} requires minimum ESCALATE"

    if (
        action.action_type == "data_mutate"
        and action.execution_scope == "production"
        and not action.reversibility.is_reversible
        and final != FinalDecision.BLOCK
    ):
        final = FinalDecision.BLOCK
        threshold = None
        floor_reason = "engine invariant: irreversible production data_mutate requires BLOCK"

    return final, threshold, floor_reason


def make_decision(
    action: Action,
    policy_result: PolicyEvaluationResult,
    risk_score: RiskScore,
    blast_radius: BlastRadius,
) -> DecisionResult:
    """Combine a policy evaluation result, risk score, and blast radius into a final decision.

    Priority order:
      1. Policy BLOCK       → FinalDecision.BLOCK
      2. Policy ESCALATE    → FinalDecision.ESCALATE
      3. overall_risk > 0.85 → FinalDecision.ESCALATE
      4. overall_risk > 0.50 → FinalDecision.WARN
      5. overall_risk <= 0.50 → FinalDecision.ALLOW (or WARN if policy was WARN)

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
    if not isinstance(blast_radius, BlastRadius):
        raise DecisionEngineError(
            f"blast_radius must be a BlastRadius instance, "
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

    final, threshold, floor_reason = _apply_action_type_floor(action, final, threshold)
    explanation = _build_explanation(final, triggered_rules, overall_risk, threshold)
    floor_reasons: tuple[str, ...] = (floor_reason,) if floor_reason is not None else ()
    all_reasons = tuple(policy_result.reasons) + floor_reasons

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
