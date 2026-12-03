"""Typed models for the ``/decisions`` and ``/evaluate`` response envelope.

Both endpoints return the identical body (see docs/api.md): the decision, the
policy decision, triggered rules, risk scores, blast radius, an explanation, and
a rich explanation. :class:`EvaluationResponse` mirrors that shape exactly and
never recomputes a decision locally — it only parses what the server returned.

Enums are defined here (not imported from ``voscus.*``) so the SDK stays
extractable to a standalone distribution.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping

from voscus_sdk.models.common import ResponseMeta, as_mapping, parse_enum

__all__ = ["DecisionOutcome", "RiskScores", "BlastRadius", "EvaluationResponse"]


class DecisionOutcome(str, Enum):
    """The engine's four-valued decision vocabulary.

    Mirrors the server's ``FinalDecision``. Deliberately does NOT include
    ``REQUIRE_APPROVAL`` — that value is not part of the contract and parsing it
    raises a validation error (see :func:`~voscus_sdk.models.common.parse_enum`).
    """

    ALLOW = "ALLOW"
    WARN = "WARN"
    ESCALATE = "ESCALATE"
    BLOCK = "BLOCK"


@dataclass(frozen=True, slots=True)
class RiskScores:
    """Per-category and overall risk scores. Unknown fields kept in ``raw``."""

    security_risk: float | None
    operational_risk: float | None
    compliance_risk: float | None
    financial_risk: float | None
    overall_risk: float | None
    weights: Mapping[str, Any]
    raw: Mapping[str, Any]

    @classmethod
    def from_dict(cls, data: Any, *, field: str = "risk_scores") -> "RiskScores":
        body = as_mapping(data, field=field)
        weights = body.get("weights")
        return cls(
            security_risk=body.get("security_risk"),
            operational_risk=body.get("operational_risk"),
            compliance_risk=body.get("compliance_risk"),
            financial_risk=body.get("financial_risk"),
            overall_risk=body.get("overall_risk"),
            weights=dict(weights) if isinstance(weights, Mapping) else {},
            raw=dict(body),
        )


@dataclass(frozen=True, slots=True)
class BlastRadius:  # pylint: disable=too-many-instance-attributes
    """Structural blast-radius summary. Unknown fields kept in ``raw``."""

    scope: str | None
    affected_systems: tuple[str, ...]
    affected_users: int | None
    is_reversible: bool | None
    recovery_difficulty: str | None
    recovery_time_minutes: int | None
    human_summary: str | None
    version: str | None
    calculation_source: str | None
    raw: Mapping[str, Any]

    @classmethod
    def from_dict(cls, data: Any, *, field: str = "blast_radius") -> "BlastRadius":
        body = as_mapping(data, field=field)
        systems = body.get("affected_systems")
        return cls(
            scope=body.get("scope"),
            affected_systems=tuple(systems) if isinstance(systems, (list, tuple)) else (),
            affected_users=body.get("affected_users"),
            is_reversible=body.get("is_reversible"),
            recovery_difficulty=body.get("recovery_difficulty"),
            recovery_time_minutes=body.get("recovery_time_minutes"),
            human_summary=body.get("human_summary"),
            version=body.get("version"),
            calculation_source=body.get("calculation_source"),
            raw=dict(body),
        )


@dataclass(frozen=True, slots=True)
class EvaluationResponse:  # pylint: disable=too-many-instance-attributes
    """Parsed ``/decisions`` or ``/evaluate`` result.

    Typed for the fields callers branch on; ``rich_explanation`` and the full
    body are preserved as mappings. The decision is always the server's — this
    model never evaluates policy locally.
    """

    decision: DecisionOutcome
    policy_decision: DecisionOutcome
    triggered_rules: tuple[str, ...]
    reasons: tuple[Any, ...]
    risk_scores: RiskScores
    blast_radius: BlastRadius
    explanation: str | None
    policy_version: str | None
    risk_threshold_triggered: bool | None
    payload_scan_stop_reason: str | None
    rich_explanation: Mapping[str, Any]
    facts_source: str | None
    request_id: str | None
    meta: ResponseMeta
    # Server-assigned identifiers of the persisted records. Present on
    # ``POST /decisions`` (which persists); ``None`` on ``POST /evaluate`` (preview,
    # no persistence). Use them to create an execution without any out-of-band lookup.
    action_id: str | None = None
    decision_id: str | None = None
    # The pending approval an ESCALATE decision created on ``POST /decisions``;
    # ``None`` for every other outcome and on ``POST /evaluate``. Pass it to
    # ``approvals.wait`` to block until a human resolves it.
    approval_id: str | None = None

    @classmethod
    def from_response(cls, body: Any, *, meta: ResponseMeta) -> "EvaluationResponse":
        data = as_mapping(body, field="response body")
        triggered = data.get("triggered_rules")
        reasons = data.get("reasons")
        rich = data.get("rich_explanation")
        return cls(
            decision=_require_outcome(data.get("decision"), field="decision"),
            policy_decision=_require_outcome(
                data.get("policy_decision"), field="policy_decision"
            ),
            triggered_rules=tuple(triggered) if isinstance(triggered, (list, tuple)) else (),
            reasons=tuple(reasons) if isinstance(reasons, (list, tuple)) else (),
            risk_scores=RiskScores.from_dict(data.get("risk_scores", {})),
            blast_radius=BlastRadius.from_dict(data.get("blast_radius", {})),
            explanation=data.get("explanation"),
            policy_version=data.get("policy_version"),
            risk_threshold_triggered=data.get("risk_threshold_triggered"),
            payload_scan_stop_reason=data.get("payload_scan_stop_reason"),
            rich_explanation=dict(rich) if isinstance(rich, Mapping) else {},
            facts_source=data.get("facts_source"),
            request_id=data.get("request_id") or meta.request_id,
            meta=meta,
            action_id=data.get("action_id"),
            decision_id=data.get("decision_id"),
            approval_id=data.get("approval_id"),
        )

    @property
    def requires_approval(self) -> bool:
        """True iff the server's decision is ``ESCALATE`` (needs a human approval).

        A **derived, read-only convenience** accessor over the server's own decision
        — computed solely as ``decision is DecisionOutcome.ESCALATE``. It is never
        serialized, transmitted, or persisted, and is not part of the server
        contract; the SDK never recomputes policy. On ``/decisions`` an ESCALATE
        response also carries the created ``approval_id`` to pass to
        ``approvals.wait`` / ``wait_for_approval``.
        """
        return self.decision is DecisionOutcome.ESCALATE


def _require_outcome(value: Any, *, field: str) -> DecisionOutcome:
    outcome = parse_enum(DecisionOutcome, value, field=field, allow_none=False)
    assert outcome is not None  # allow_none=False guarantees non-None
    return outcome
