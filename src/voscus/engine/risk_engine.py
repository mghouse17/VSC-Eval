"""Deterministic risk scoring engine for Voscus Core.

Computes security, operational, compliance, and financial risk dimensions
from an Action and caller-supplied context. No LLM, no ML, no network calls.
Every score is reproducible given the same inputs.
"""

from __future__ import annotations

from typing import Any

from voscus.engine.action_schema import Action
from voscus.engine.risk_score import RiskScore, RiskWeights
from voscus.engine.types import ActionType


class RiskEngineError(ValueError):
    """Raised when the risk engine receives invalid or incompatible inputs."""


_PRODUCTION_ENVS: frozenset[str] = frozenset({"production", "prod"})
_FINANCIAL_SCALE: float = 500_000.0

# Additive payload signals for security risk. Only boolean True triggers each entry.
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
    if isinstance(value, bool):
        raise RiskEngineError(f"{name} must be an int, got bool")
    if not isinstance(value, int):
        raise RiskEngineError(f"{name} must be an int, got {type(value).__name__!r}")
    if value < 0:
        raise RiskEngineError(f"{name} must be >= 0, got {value!r}")


def _is_production(action: Action) -> bool:
    """Return True if the action targets a production environment.

    Checks action.context.environment and payload["environment"] (if present).
    Both checks are case-insensitive. Non-string payload environment is ignored.
    """
    if action.context.environment.lower() in _PRODUCTION_ENVS:
        return True
    payload_env = action.payload.get("environment")
    return isinstance(payload_env, str) and payload_env.lower() in _PRODUCTION_ENVS


def calculate_security_risk(action: Action) -> float:
    """Compute security risk [0.0, 1.0] from credential and permission signals.

    Additive signals (capped at 1.0):
      - payload["secrets_detected"] is True  → +0.95
      - payload["ssl_disabled"] is True       → +0.90
      - payload["permission_escalation"] is True → +0.80
      - action.action_type == PERMISSION_GRANT   → +0.80

    Only boolean True triggers each payload signal — "true" and integer 1 do not.
    """
    if not isinstance(action, Action):
        raise RiskEngineError(
            f"action must be an Action instance, got {type(action).__name__!r}"
        )
    score = 0.0
    for key, weight in _SECURITY_SIGNALS:
        if action.payload.get(key) is True:
            score += weight
    if action.action_type == ActionType.PERMISSION_GRANT:
        score += 0.80
    return min(score, 1.0)


def calculate_operational_risk(
    action: Action,
    services_affected: int = 0,
    users_affected: int = 0,
) -> float:
    """Compute operational risk [0.0, 1.0] from blast radius and environment signals.

    Additive signals (capped at 1.0):
      - production environment (context or payload, case-insensitive) → +0.30
      - services_affected > 5                                          → +0.30
      - not action.reversibility.is_reversible                         → +0.40
      - users_affected > 100_000                                       → +0.20

    services_affected and users_affected must be non-negative ints; bools are rejected.
    """
    if not isinstance(action, Action):
        raise RiskEngineError(
            f"action must be an Action instance, got {type(action).__name__!r}"
        )
    _validate_count("services_affected", services_affected)
    _validate_count("users_affected", users_affected)
    score = 0.0
    if _is_production(action):
        score += 0.30
    if services_affected > 5:
        score += 0.30
    if not action.reversibility.is_reversible:
        score += 0.40
    if users_affected > 100_000:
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

    Raises RiskEngineError for: bool expected_loss, non-numeric expected_loss, negative value.

    Note: RISK_ENGINE_WEIGHTS.financial == 0.00, so this dimension does not contribute
    to overall_risk. It is reserved for future connector enrichment.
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
    users_affected: int = 0,
) -> RiskScore:
    """Compute a full RiskScore for an action using RISK_ENGINE_WEIGHTS.

    Derives all four risk dimensions deterministically:
      - security_risk:    payload credential/permission signals
      - operational_risk: blast radius, reversibility, and environment
      - compliance_risk:  policy violation flag (0.0 or 0.70)
      - financial_risk:   expected_loss for banking actions (zero-weighted in overall_risk)

    Raises RiskEngineError for any invalid argument.
    """
    if not isinstance(action, Action):
        raise RiskEngineError(
            f"action must be an Action instance, got {type(action).__name__!r}"
        )
    _validate_count("services_affected", services_affected)
    _validate_count("users_affected", users_affected)
    if not isinstance(policy_violation, bool):
        raise RiskEngineError(
            f"policy_violation must be a bool, got {type(policy_violation).__name__!r}"
        )
    return RiskScore(
        security_risk=calculate_security_risk(action),
        operational_risk=calculate_operational_risk(action, services_affected, users_affected),
        compliance_risk=calculate_compliance_risk(policy_violation),
        financial_risk=calculate_financial_risk(action),
        weights=RISK_ENGINE_WEIGHTS,
    )
