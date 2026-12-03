"""Canonical Decision — the immutable record of the deterministic engine's
evaluation of one Action.

Decision does NOT reimplement or re-derive anything: it is a thin, immutable
wrapper around the Phase 0 engine's own ``voscus.engine.orchestrator.
EvaluationResult`` / ``voscus.engine.decision_engine.DecisionResult``. The
engine's outcome vocabulary (ALLOW/WARN/ESCALATE/BLOCK) is reused UNCHANGED
as ``voscus.domain_model.enums.DecisionOutcome`` — see docs/domain-model.md
"Decision Vocabulary" for why this repo does not adopt the three-valued
ALLOW/DENY/ESCALATE vocabulary suggested in the Phase 1 brief.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from types import MappingProxyType
from typing import Any, Mapping

from voscus.domain_model.common import (
    format_utc,
    CURRENT_SCHEMA_VERSION,
    MAX_EVIDENCE_BYTES,
    MAX_METADATA_BYTES,
    DomainModelError,
    coerce_enum,
    new_id,
    parse_timestamp,
    utc_now,
    validate_id,
    validate_json_mapping,
    validate_non_empty_string,
    validate_optional_id,
    validate_optional_string,
)
from voscus.domain_model.enums import DecisionOutcome
from voscus.engine.decision_engine import RISK_THRESHOLD_HIGH, RISK_THRESHOLD_MEDIUM, ENGINE_VERSION
from voscus.engine.orchestrator import EvaluationResult
from voscus.engine.serialization import JsonSerializable

__all__ = ["DecisionValidationError", "risk_level_for_score", "Decision"]


class DecisionValidationError(DomainModelError):
    """Raised when a Decision fails validation."""


_DECISION_FIELDS = frozenset(
    {
        "decision_id", "schema_version", "action_id", "project_id", "session_id",
        "run_id", "outcome", "risk_score", "risk_level", "reason_codes",
        "explanation", "policy_id", "policy_version", "engine_version",
        "evaluated_at", "requires_approval", "approval_requirements", "evidence",
        "metadata",
    }
)

_RISK_LEVELS = frozenset({"low", "medium", "high"})


def risk_level_for_score(risk_score: float) -> str:
    """Bucket an overall_risk value into low/medium/high using the SAME
    thresholds voscus.engine.decision_engine.make_decision() uses for the
    WARN/ESCALATE risk floors, so Decision.risk_level can never disagree with
    the outcome the engine actually produced.
    """
    if risk_score > RISK_THRESHOLD_HIGH:
        return "high"
    if risk_score > RISK_THRESHOLD_MEDIUM:
        return "medium"
    return "low"


@dataclass(frozen=True, kw_only=True)
# pylint: disable=too-many-instance-attributes
class Decision(JsonSerializable):
    """Immutable record of one deterministic-engine evaluation of an Action.

    Decisions are NEVER recalculated in place: reevaluating an Action (new
    policy, new engine version) produces a NEW Decision row referencing the
    same action_id. See docs/domain-model.md "Decision Reevaluation".
    """

    decision_id: str = field(default_factory=new_id)
    schema_version: str = CURRENT_SCHEMA_VERSION
    action_id: str
    project_id: str | None = None
    session_id: str | None = None
    run_id: str | None = None
    outcome: DecisionOutcome
    risk_score: float
    risk_level: str
    reason_codes: tuple[str, ...] = ()
    explanation: str
    policy_id: str | None = None
    policy_version: str
    engine_version: str = ENGINE_VERSION
    evaluated_at: datetime
    requires_approval: bool
    approval_requirements: Mapping[str, Any] | None = None
    evidence: Mapping[str, Any] = field(default_factory=dict)
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:  # pylint: disable=too-many-branches
        err = DecisionValidationError
        object.__setattr__(
            self, "decision_id", validate_id("Decision.decision_id", self.decision_id, err)
        )
        if self.schema_version != CURRENT_SCHEMA_VERSION:
            raise err(
                f"Decision.schema_version must be {CURRENT_SCHEMA_VERSION!r}, "
                f"got {self.schema_version!r}"
            )
        object.__setattr__(
            self, "action_id", validate_id("Decision.action_id", self.action_id, err)
        )
        object.__setattr__(
            self, "project_id",
            validate_optional_id("Decision.project_id", self.project_id, err),
        )
        object.__setattr__(
            self, "session_id",
            validate_optional_id("Decision.session_id", self.session_id, err),
        )
        object.__setattr__(
            self, "run_id", validate_optional_id("Decision.run_id", self.run_id, err)
        )
        object.__setattr__(
            self, "outcome",
            coerce_enum(DecisionOutcome, self.outcome, name="Decision.outcome", error_type=err),
        )
        if isinstance(self.risk_score, bool) or not isinstance(self.risk_score, (int, float)):
            raise err("Decision.risk_score must be numeric")
        if not 0.0 <= float(self.risk_score) <= 1.0:
            raise err("Decision.risk_score must be between 0.0 and 1.0")
        if self.risk_level not in _RISK_LEVELS:
            raise err(f"Decision.risk_level must be one of: {sorted(_RISK_LEVELS)}")
        expected_level = risk_level_for_score(float(self.risk_score))
        if self.risk_level != expected_level:
            raise err(
                f"Decision.risk_level {self.risk_level!r} is inconsistent with risk_score "
                f"{self.risk_score!r} (expected {expected_level!r})"
            )
        if not isinstance(self.reason_codes, (list, tuple)) or not all(
            isinstance(r, str) for r in self.reason_codes
        ):
            raise err("Decision.reason_codes must be a list/tuple of strings")
        object.__setattr__(self, "reason_codes", tuple(self.reason_codes))
        object.__setattr__(
            self, "explanation",
            validate_non_empty_string("Decision.explanation", self.explanation, err),
        )
        object.__setattr__(
            self, "policy_id",
            validate_optional_string("Decision.policy_id", self.policy_id, err),
        )
        object.__setattr__(
            self, "policy_version",
            validate_non_empty_string("Decision.policy_version", self.policy_version, err),
        )
        object.__setattr__(
            self, "engine_version",
            validate_non_empty_string("Decision.engine_version", self.engine_version, err),
        )
        object.__setattr__(
            self, "evaluated_at",
            parse_timestamp(self.evaluated_at, name="Decision.evaluated_at", error_type=err),
        )
        if not isinstance(self.requires_approval, bool):
            raise err("Decision.requires_approval must be a bool")
        expected_requires_approval = self.outcome == DecisionOutcome.ESCALATE
        if self.requires_approval != expected_requires_approval:
            raise err(
                "Decision.requires_approval must be True iff outcome is ESCALATE "
                f"(outcome={self.outcome.value!r}, requires_approval={self.requires_approval!r})"
            )
        if self.approval_requirements is not None:
            object.__setattr__(
                self, "approval_requirements",
                MappingProxyType(
                    validate_json_mapping(
                        "Decision.approval_requirements",
                        self.approval_requirements,
                        max_bytes=MAX_METADATA_BYTES,
                        error_type=err,
                    )
                ),
            )
        evidence = validate_json_mapping(
            "Decision.evidence", self.evidence, max_bytes=MAX_EVIDENCE_BYTES, error_type=err
        )
        object.__setattr__(self, "evidence", MappingProxyType(evidence))
        metadata = validate_json_mapping(
            "Decision.metadata", self.metadata, max_bytes=MAX_METADATA_BYTES, error_type=err
        )
        object.__setattr__(self, "metadata", MappingProxyType(metadata))

    @classmethod
    # pylint: disable=too-many-arguments
    def from_evaluation(
        cls,
        *,
        action_id: str,
        evaluation: EvaluationResult,
        decision_id: str | None = None,
        project_id: str | None = None,
        session_id: str | None = None,
        run_id: str | None = None,
        policy_id: str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> Decision:
        """Build a canonical, immutable Decision from a Phase 0 EvaluationResult.

        This is the sole supported construction path for a real evaluation —
        every field is derived from evaluation, never independently
        recomputed, so a canonical Decision can never disagree with the
        engine result it was built from.
        """
        if not isinstance(evaluation, EvaluationResult):
            raise DecisionValidationError(
                f"evaluation must be an EvaluationResult, got {type(evaluation).__name__!r}"
            )
        dr = evaluation.decision_result
        outcome = DecisionOutcome(dr.decision.value)
        risk_score = dr.risk_scores.overall_risk
        return cls(
            decision_id=decision_id or new_id(),
            action_id=action_id,
            project_id=project_id,
            session_id=session_id,
            run_id=run_id,
            outcome=outcome,
            risk_score=risk_score,
            risk_level=risk_level_for_score(risk_score),
            reason_codes=dr.triggered_rules,
            explanation=dr.explanation,
            policy_id=policy_id,
            policy_version=dr.policy_version,
            engine_version=ENGINE_VERSION,
            evaluated_at=utc_now(),
            requires_approval=outcome == DecisionOutcome.ESCALATE,
            evidence={
                "risk_scores": dr.risk_scores.to_dict(),
                "blast_radius": dr.blast_radius.to_dict(),
                "policy_decision": dr.policy_decision.value,
                "risk_threshold_triggered": dr.risk_threshold_triggered,
                "payload_scan_stop_reason": dr.payload_scan_stop_reason,
                "reasons": list(dr.reasons),
                "facts_source": evaluation.facts_source,
            },
            metadata=dict(metadata) if metadata is not None else {},
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision_id": self.decision_id,
            "schema_version": self.schema_version,
            "action_id": self.action_id,
            "project_id": self.project_id,
            "session_id": self.session_id,
            "run_id": self.run_id,
            "outcome": self.outcome.value,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "reason_codes": list(self.reason_codes),
            "explanation": self.explanation,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "engine_version": self.engine_version,
            "evaluated_at": format_utc(self.evaluated_at),
            "requires_approval": self.requires_approval,
            "approval_requirements": (
                dict(self.approval_requirements) if self.approval_requirements is not None else None
            ),
            "evidence": dict(self.evidence),
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Decision:
        if not isinstance(data, dict):
            raise DecisionValidationError("Decision data must be a dictionary")
        unknown = sorted(set(data) - _DECISION_FIELDS)
        if unknown:
            raise DecisionValidationError(f"Unknown Decision field(s): {', '.join(unknown)}")
        required = (
            "action_id", "outcome", "risk_score", "risk_level", "explanation",
            "policy_version", "evaluated_at", "requires_approval",
        )
        missing = [k for k in required if k not in data]
        if missing:
            raise DecisionValidationError(
                f"Decision data is missing required field(s): {', '.join(missing)}"
            )
        try:
            outcome = DecisionOutcome(data["outcome"])
        except ValueError as exc:
            raise DecisionValidationError(str(exc)) from exc
        kwargs: dict[str, Any] = {
            "action_id": data["action_id"],
            "outcome": outcome,
            "risk_score": data["risk_score"],
            "risk_level": data["risk_level"],
            "explanation": data["explanation"],
            "policy_version": data["policy_version"],
            "evaluated_at": data["evaluated_at"],
            "requires_approval": data["requires_approval"],
        }
        for opt in (
            "decision_id", "schema_version", "project_id", "session_id", "run_id",
            "reason_codes", "policy_id", "engine_version", "approval_requirements",
            "evidence", "metadata",
        ):
            if opt in data:
                kwargs[opt] = data[opt]
        return cls(**kwargs)
