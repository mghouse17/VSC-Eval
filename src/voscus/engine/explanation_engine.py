"""Deterministic, template-based Explanation Engine for Voscus Core.

Produces a human-readable Explanation from a DecisionResult and its inputs.
v1 invariant: the same inputs MUST always produce identical explanations.
No randomness, external services, network calls, or LLMs participate here.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from voscus.engine.action_schema import Action
from voscus.engine.blast_radius import SoftwareBlastRadius
from voscus.engine.decision_engine import BlastRadius, DecisionResult
from voscus.engine.types import FinalDecision
from voscus.engine.validation import ensure_mapping, reject_unknown_keys, require_keys

EXPLANATION_VERSION = "1.0"

MAX_RESOURCE_LENGTH = 100

_ALLOWED_SEVERITIES = frozenset({"info", "low", "medium", "high", "critical"})
_ALLOWED_SOURCES = frozenset({"template"})

_TRIGGERED_RULE_FIELDS = frozenset({"id", "name", "severity"})

_EXPLANATION_FIELDS = frozenset(
    {
        "triggered_rule",
        "relevance",
        "blast_radius_summary",
        "recommended_action",
        "narrative",
        "version",
        "source",
    }
)

_VERB_PHRASE_MAP: dict[str, str] = {
    "code_write": "modifying",
    "config_change": "changing",
    "data_access": "accessing",
    "data_mutate": "modifying",
    "permission_grant": "granting access to",
    "governance_decision": "deciding on",
}
_DEFAULT_VERB_PHRASE = "performing action on"

_CONSEQUENCE_MAP: dict[FinalDecision, str] = {
    FinalDecision.BLOCK: "creates unacceptable risk",
    FinalDecision.REQUIRE_APPROVAL: "requires human approval",
    FinalDecision.WARN: "may require attention",
    FinalDecision.ALLOW: "is within current policy and risk bounds",
}

_RECOMMENDATION_MAP: dict[FinalDecision, str] = {
    FinalDecision.BLOCK: "Do not proceed until the policy violation is resolved.",
    FinalDecision.REQUIRE_APPROVAL: "Submit this action for human review before proceeding.",
    FinalDecision.WARN: "Proceed carefully and review the warning context.",
    FinalDecision.ALLOW: "Proceed with the action.",
}

_FALLBACK_SEVERITY_MAP: dict[FinalDecision, str] = {
    FinalDecision.BLOCK: "critical",
    FinalDecision.REQUIRE_APPROVAL: "high",
    FinalDecision.WARN: "medium",
    FinalDecision.ALLOW: "info",
}


class ExplanationError(ValueError):
    """Raised when explanation inputs are invalid or cannot produce a valid Explanation."""


@dataclass(frozen=True, kw_only=True)
class TriggeredRule:
    """A policy rule that triggered and influenced the decision.

    name is optional at construction time. When None it is coerced to id so that
    downstream display code always has a non-empty string — forward-compatible with
    Phase 1 policies that carry human-readable names.
    """

    id: str
    name: str | None = None
    severity: str

    def __post_init__(self) -> None:
        if not isinstance(self.id, str) or not self.id.strip():
            raise ExplanationError("TriggeredRule.id must be a non-empty string")
        if self.name is None:
            object.__setattr__(self, "name", self.id)
        if not isinstance(self.name, str) or not self.name.strip():
            raise ExplanationError("TriggeredRule.name must be a non-empty string")
        if self.severity not in _ALLOWED_SEVERITIES:
            allowed = ", ".join(sorted(_ALLOWED_SEVERITIES))
            raise ExplanationError(
                f"TriggeredRule.severity must be one of: {allowed}"
            )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible dictionary representation."""
        return {"id": self.id, "name": self.name, "severity": self.severity}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TriggeredRule:
        """Construct a TriggeredRule from a plain dictionary."""
        ensure_mapping("TriggeredRule", data, ExplanationError)
        require_keys(data, ("id", "severity"), "TriggeredRule", ExplanationError)
        reject_unknown_keys(
            data, _TRIGGERED_RULE_FIELDS, "TriggeredRule", ExplanationError
        )
        return cls(
            id=data["id"],
            name=data.get("name"),
            severity=data["severity"],
        )

    def to_json(self) -> str:
        """Serialize to a JSON string."""
        return json.dumps(self.to_dict())

    @classmethod
    def from_json(cls, json_str: str) -> TriggeredRule:
        """Deserialize from a JSON string."""
        return cls.from_dict(json.loads(json_str))


@dataclass(frozen=True, kw_only=True)
class Explanation:
    """Human-readable explanation of a governance decision.

    version validation policy:
      Constructor — accepts any non-empty string (migration scripts may construct
      objects with different versions simultaneously).
      from_dict / from_json — strict: raises ExplanationError if version != EXPLANATION_VERSION.

    source validation policy:
      Constructor — strict: must be in _ALLOWED_SOURCES (Phase 0: "template" only).
      Future values: "llm", "hybrid" — added when those implementations exist.
    """

    triggered_rule: TriggeredRule | None
    relevance: str
    blast_radius_summary: str
    recommended_action: str
    narrative: str
    version: str = field(default=EXPLANATION_VERSION)
    source: str = field(default="template")

    def __post_init__(self) -> None:
        if self.triggered_rule is not None and not isinstance(
            self.triggered_rule, TriggeredRule
        ):
            raise ExplanationError(
                "Explanation.triggered_rule must be a TriggeredRule or None"
            )
        for fname in ("relevance", "blast_radius_summary", "recommended_action", "narrative"):
            val = getattr(self, fname)
            if not isinstance(val, str) or not val.strip():
                raise ExplanationError(
                    f"Explanation.{fname} must be a non-empty string"
                )
        if not isinstance(self.version, str) or not self.version.strip():
            raise ExplanationError("Explanation.version must be a non-empty string")
        if self.source not in _ALLOWED_SOURCES:
            allowed = ", ".join(sorted(_ALLOWED_SOURCES))
            raise ExplanationError(
                f"Explanation.source must be one of: {allowed}"
            )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible dictionary representation."""
        return {
            "triggered_rule": (
                self.triggered_rule.to_dict() if self.triggered_rule is not None else None
            ),
            "relevance": self.relevance,
            "blast_radius_summary": self.blast_radius_summary,
            "recommended_action": self.recommended_action,
            "narrative": self.narrative,
            "version": self.version,
            "source": self.source,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Explanation:
        """Construct an Explanation from a plain dictionary.

        Raises ExplanationError if the version in data does not match EXPLANATION_VERSION.
        """
        ensure_mapping("Explanation", data, ExplanationError)
        if "version" in data and data["version"] != EXPLANATION_VERSION:
            raise ExplanationError(
                f"Unsupported Explanation version {data['version']!r}; "
                f"expected {EXPLANATION_VERSION!r}"
            )
        reject_unknown_keys(data, _EXPLANATION_FIELDS, "Explanation", ExplanationError)
        require_keys(
            data,
            ("relevance", "blast_radius_summary", "recommended_action", "narrative"),
            "Explanation",
            ExplanationError,
        )
        raw_rule = data.get("triggered_rule")
        triggered_rule = (
            TriggeredRule.from_dict(raw_rule) if raw_rule is not None else None
        )
        return cls(
            triggered_rule=triggered_rule,
            relevance=data["relevance"],
            blast_radius_summary=data["blast_radius_summary"],
            recommended_action=data["recommended_action"],
            narrative=data["narrative"],
            version=data.get("version", EXPLANATION_VERSION),
            source=data.get("source", "template"),
        )

    def to_json(self) -> str:
        """Serialize to a JSON string."""
        return json.dumps(self.to_dict())

    @classmethod
    def from_json(cls, json_str: str) -> Explanation:
        """Deserialize from a JSON string."""
        return cls.from_dict(json.loads(json_str))


def _get_blast_radius_summary(blast_radius: SoftwareBlastRadius | BlastRadius) -> str:
    """Extract a human-readable blast-radius summary.

    SoftwareBlastRadius carries a pre-built human_summary; BlastRadius does not, so
    we build one from its to_dict() fields.
    """
    if hasattr(blast_radius, "human_summary"):
        return blast_radius.human_summary  # type: ignore[union-attr]

    d = blast_radius.to_dict()
    scope = d.get("scope", "unknown")
    systems_list = d.get("affected_systems", [])
    systems = ", ".join(systems_list) if systems_list else "unknown"
    users = d.get("estimated_users_affected")
    users_str = str(users) if users is not None else "unknown"
    return (
        f"Scope is {scope}. "
        f"Affected systems: {systems}. "
        f"Estimated affected users: {users_str}."
    )


def _build_narrative(
    action_type: str, target_resource: str, decision: FinalDecision
) -> str:
    """Build the deterministic narrative sentence."""
    verb_phrase = _VERB_PHRASE_MAP.get(action_type, _DEFAULT_VERB_PHRASE)
    obj = target_resource.strip() or "the target resource"
    if len(obj) > MAX_RESOURCE_LENGTH:
        obj = obj[:MAX_RESOURCE_LENGTH].rstrip() + "..."
    consequence = _CONSEQUENCE_MAP[decision]
    recommendation = _RECOMMENDATION_MAP[decision]
    decision_label = decision.value
    return (
        f"Agent is {verb_phrase} {obj}. "
        f"This action {consequence}. "
        f"Decision: {decision_label}. "
        f"Therefore: {recommendation}"
    )


def _build_fallback_triggered_rule(
    decision_result: DecisionResult,
) -> TriggeredRule | None:
    """Create a TriggeredRule from the first rule ID in decision_result.triggered_rules.

    Returns None when no rules triggered (normal for ALLOW decisions).
    name is set to None and coerced to id by TriggeredRule.__post_init__.
    """
    if not decision_result.triggered_rules:
        return None
    first_id = decision_result.triggered_rules[0]
    severity = _FALLBACK_SEVERITY_MAP[decision_result.decision]
    return TriggeredRule(id=first_id, name=None, severity=severity)


def _build_relevance(triggered_rule: TriggeredRule | None) -> str:
    """Build the relevance sentence."""
    if triggered_rule is not None:
        return (
            f"Rule {triggered_rule.id} ({triggered_rule.severity}) matched the action "
            f"and influenced the decision."
        )
    return (
        "No policy rule directly triggered. "
        "The explanation is derived from risk assessment and blast-radius context."
    )


def build_explanation(
    action: Action,
    decision_result: DecisionResult,
    blast_radius: SoftwareBlastRadius | BlastRadius,
    triggered_rule: TriggeredRule | None = None,
) -> Explanation:
    """Build a deterministic Explanation from a finalized decision and its inputs.

    blast_radius is accepted as a separate parameter (not read from decision_result.blast_radius)
    because DecisionResult.blast_radius is typed as BlastRadius. Callers who ran
    calculate_software_blast_radius() have a SoftwareBlastRadius with a richer human_summary —
    accepting it separately lets them pass whichever model they have.

    Raises ExplanationError if any input is not of the expected type.
    """
    if not isinstance(action, Action):
        raise ExplanationError(
            f"action must be an Action instance, got {type(action).__name__!r}"
        )
    if not isinstance(decision_result, DecisionResult):
        raise ExplanationError(
            f"decision_result must be a DecisionResult instance, "
            f"got {type(decision_result).__name__!r}"
        )
    if not isinstance(blast_radius, (SoftwareBlastRadius, BlastRadius)):
        raise ExplanationError(
            f"blast_radius must be SoftwareBlastRadius or BlastRadius, "
            f"got {type(blast_radius).__name__!r}"
        )

    resolved_rule = (
        triggered_rule
        if triggered_rule is not None
        else _build_fallback_triggered_rule(decision_result)
    )

    return Explanation(
        triggered_rule=resolved_rule,
        relevance=_build_relevance(resolved_rule),
        blast_radius_summary=_get_blast_radius_summary(blast_radius),
        recommended_action=_RECOMMENDATION_MAP[decision_result.decision],
        narrative=_build_narrative(
            action.action_type, action.target_resource, decision_result.decision
        ),
        version=EXPLANATION_VERSION,
        source="template",
    )
