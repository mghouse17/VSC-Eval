"""Deterministic risk scoring engine for Voscus Core.

Computes security, operational, compliance, and financial risk dimensions
from an Action and caller-supplied context. No LLM, no ML, no network calls.
Every score is reproducible given the same inputs.

Trust boundary: risk-relevant signals come ONLY from ConnectorObservation or from
action structural fields (action_type, execution_scope, reversibility, context.environment).
action.payload is never read for risk decisions — it is untrusted agent self-report.
"""

from __future__ import annotations

from typing import Any

from voscus.domain.environment import production_signals
from voscus.engine.action_schema import Action
from voscus.engine.connector_observation import ConnectorObservation
from voscus.engine.risk_score import RiskScore, RiskWeights
from voscus.engine.types import ActionType
from voscus.engine.validation import validate_non_negative_int


class RiskEngineError(ValueError):
    """Raised when the risk engine receives invalid or incompatible inputs."""


_FINANCIAL_SCALE: float = 500_000.0

# Security signals sourced ONLY from ConnectorObservation — never from action.payload.
# The field names map to ConnectorObservation attributes.
_SECURITY_SIGNALS: tuple[tuple[str, float], ...] = (
    ("secrets_detected", 0.95),
    ("ssl_disabled", 0.90),
    ("permission_escalation", 0.80),
)

RISK_ENGINE_WEIGHTS = RiskWeights(
    security=0.15,
    operational=0.80,
    compliance=0.05,
    # financial is computed and stored in RiskScore but does not affect overall_risk under
    # these weights. The dimension is a placeholder for future connector-specific enrichment.
    financial=0.00,
)


def _validate_count(name: str, value: Any) -> None:
    """Raise RiskEngineError if value is not a non-negative int (bools rejected)."""
    validate_non_negative_int(name, value, RiskEngineError)


def _is_production(
    action: Action,
    observation: ConnectorObservation | None = None,
) -> bool:
    """Return True if the action targets a production environment.

    Thin adapter over the canonical shared resolver (voscus.domain.environment),
    the sole implementation of production determination. It only extracts the
    primitive signals — it contains no detection or normalization logic of its
    own. Production is a monotonic OR across three independent signals:
    execution_scope, the connector-observed environment, and the agent-claimed
    context environment. No signal suppresses another (a non-production
    observation never cancels a production claim).

    action.payload["environment"] is never read — it is untrusted agent self-report.
    """
    return production_signals(
        execution_scope=action.execution_scope,
        observed_environment=observation.environment if observation is not None else None,
        claimed_environment=action.context.environment,
    ).is_production


def calculate_security_risk(
    action: Action,
    observation: ConnectorObservation | None = None,
) -> float:
    """Compute security risk [0.0, 1.0] from credential and permission signals.

    Additive signals (capped at 1.0):
      - observation.secrets_detected is True     → +0.95
      - observation.ssl_disabled is True          → +0.90
      - observation.permission_escalation is True → +0.80
      - action.action_type == PERMISSION_GRANT    → +0.80

    Security signals come ONLY from ConnectorObservation, not from action.payload.
    Without a trusted observation, the only structural signal is action_type.
    Only boolean True triggers each observation signal — None does not.
    """
    if not isinstance(action, Action):
        raise RiskEngineError(
            f"action must be an Action instance, got {type(action).__name__!r}"
        )
    score = 0.0
    if observation is not None:
        for key, weight in _SECURITY_SIGNALS:
            if getattr(observation, key) is True:
                score += weight
    if action.action_type == ActionType.PERMISSION_GRANT:
        score += 0.80
    return min(score, 1.0)


def calculate_operational_risk(
    action: Action,
    services_affected: int = 0,
    users_affected: int | None = None,
    observation: ConnectorObservation | None = None,
) -> float:
    """Compute operational risk [0.0, 1.0] from blast radius and environment signals.

    Additive signals (capped at 1.0):
      - production environment (observation or context, NOT payload) → +0.30
      - services_affected > 5                                         → +0.30
      - not action.reversibility.is_reversible                        → +0.40
      - users_affected is a KNOWN count > 100_000                     → +0.20

    users_affected=None means unknown user impact. Unknown user impact is
    represented as None rather than falsely reported as zero, but currently
    contributes the same numerical risk as a known count of zero — the users
    signal is an additive aggravator for known-large impact, not a mitigator.

    services_affected must be a non-negative int; users_affected must be a
    non-negative int or None; bools are rejected in both.
    """
    if not isinstance(action, Action):
        raise RiskEngineError(
            f"action must be an Action instance, got {type(action).__name__!r}"
        )
    _validate_count("services_affected", services_affected)
    if users_affected is not None:
        _validate_count("users_affected", users_affected)
    score = 0.0
    if _is_production(action, observation):
        score += 0.30
    if services_affected > 5:
        score += 0.30
    if not action.reversibility.is_reversible:
        score += 0.40
    if users_affected is not None and users_affected > 100_000:
        score += 0.20
    return min(score, 1.0)


def calculate_compliance_risk(policy_violation: bool = False) -> float:
    """Compute compliance risk from the policy evaluation outcome.

    Returns 0.70 if policy_violation is True, 0.0 if False.
    Non-bool policy_violation raises RiskEngineError — no coercion.
    """
    if not isinstance(policy_violation, bool):
        raise RiskEngineError(
            f"policy_violation must be a bool, got {type(policy_violation).__name__!r}"
        )
    return 0.70 if policy_violation else 0.0


def calculate_financial_risk(action: Action) -> float:
    """Compute financial risk [0.0, 1.0] from expected_loss for banking actions.

    Returns 0.0 for non-banking target systems (case-insensitive match on "banking").
    For banking: financial_risk = min(payload["expected_loss"] / 500_000, 1.0).
    Missing or None expected_loss returns 0.0.

    Note: expected_loss is sourced from payload for banking connectors — this is
    acceptable because a higher expected_loss only increases financial risk (an agent
    cannot lower risk by inflating this value). The field is zero-weighted under
    RISK_ENGINE_WEIGHTS, reserved for future connector enrichment.

    Raises RiskEngineError for: bool expected_loss, non-numeric expected_loss, negative value.
    """
    if not isinstance(action, Action):
        raise RiskEngineError(
            f"action must be an Action instance, got {type(action).__name__!r}"
        )
    if action.target_system.lower() != "banking":
        return 0.0
    raw = action.payload.get("expected_loss")
    if raw is None:
        return 0.0
    if isinstance(raw, bool):
        raise RiskEngineError("expected_loss must be a number, got bool")
    if not isinstance(raw, (int, float)):
        raise RiskEngineError(
            f"expected_loss must be a number, got {type(raw).__name__!r}"
        )
    if raw < 0:
        raise RiskEngineError(f"expected_loss must be >= 0, got {raw!r}")
    return min(raw / _FINANCIAL_SCALE, 1.0)


def calculate_risk_score(
    action: Action,
    policy_violation: bool = False,
    services_affected: int = 0,
    users_affected: int | None = None,
    observation: ConnectorObservation | None = None,
) -> RiskScore:
    """Compute a full RiskScore for an action using RISK_ENGINE_WEIGHTS.

    Derives all four risk dimensions deterministically:
      - security_risk:    observation credential/permission signals + action_type
      - operational_risk: blast radius, reversibility, and environment
      - compliance_risk:  policy violation flag (0.0 or 0.70)
      - financial_risk:   expected_loss for banking actions (zero-weighted in overall_risk)

    users_affected=None means unknown user impact — see calculate_operational_risk
    for the unknown-vs-zero semantics.

    Risk-relevant signals come from ConnectorObservation (when provided) or from
    action structural fields — never from action.payload.

    Raises RiskEngineError for any invalid argument.
    """
    if not isinstance(action, Action):
        raise RiskEngineError(
            f"action must be an Action instance, got {type(action).__name__!r}"
        )
    _validate_count("services_affected", services_affected)
    if users_affected is not None:
        _validate_count("users_affected", users_affected)
    if not isinstance(policy_violation, bool):
        raise RiskEngineError(
            f"policy_violation must be a bool, got {type(policy_violation).__name__!r}"
        )
    return RiskScore(
        security_risk=calculate_security_risk(action, observation),
        operational_risk=calculate_operational_risk(
            action, services_affected, users_affected, observation
        ),
        compliance_risk=calculate_compliance_risk(policy_violation),
        financial_risk=calculate_financial_risk(action),
        weights=RISK_ENGINE_WEIGHTS,
    )
