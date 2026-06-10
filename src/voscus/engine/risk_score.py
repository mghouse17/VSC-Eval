"""Risk scoring data structures for Voscus Core."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from voscus.engine.validation import ensure_mapping, reject_unknown_keys, require_keys

_WEIGHTS_SUM_TOLERANCE = 1e-9
# Belt-and-suspenders tolerance for computed overall_risk; guards against floating-point drift.
_OVERALL_RISK_TOLERANCE = 1e-9

_WEIGHT_FIELDS: tuple[str, ...] = ("security", "operational", "compliance", "financial")
_RISK_DIMENSION_FIELDS: tuple[str, ...] = (
    "security_risk",
    "operational_risk",
    "compliance_risk",
    "financial_risk",
)
_RISK_WEIGHT_KEYS = frozenset(_WEIGHT_FIELDS)
_RISK_SCORE_KEYS = frozenset(_RISK_DIMENSION_FIELDS + ("weights", "overall_risk"))


class RiskScoreValidationError(ValueError):
    """Raised when a RiskScore or RiskWeights fails validation."""


def _validate_numeric_field(class_prefix: str, name: str, value: Any) -> None:
    """Raise RiskScoreValidationError if value is not numeric (int/float) in [0.0, 1.0]."""
    if isinstance(value, bool):
        raise RiskScoreValidationError(f"{class_prefix}.{name} must be a float, got bool")
    if not isinstance(value, (int, float)):
        raise RiskScoreValidationError(
            f"{class_prefix}.{name} must be numeric, got {type(value).__name__!r}"
        )
    if not 0.0 <= value <= 1.0:
        raise RiskScoreValidationError(
            f"{class_prefix}.{name} must be between 0.0 and 1.0, got {value!r}"
        )


@dataclass(frozen=True, kw_only=True)
class RiskWeights:
    """Immutable weights for the four risk dimensions. Must sum to 1.0 within tolerance."""

    security: float
    operational: float
    compliance: float
    financial: float

    def __post_init__(self) -> None:
        for name in _WEIGHT_FIELDS:
            _validate_numeric_field("RiskWeights", name, getattr(self, name))
        total = self.security + self.operational + self.compliance + self.financial
        if abs(total - 1.0) > _WEIGHTS_SUM_TOLERANCE:
            raise RiskScoreValidationError(
                f"RiskWeights must sum to 1.0, got {total!r}"
            )

    def to_dict(self) -> dict[str, float]:
        """Return a JSON-compatible dictionary representation."""
        return {
            "security": self.security,
            "operational": self.operational,
            "compliance": self.compliance,
            "financial": self.financial,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RiskWeights:
        """Construct a RiskWeights from a plain dictionary."""
        ensure_mapping("RiskWeights", data, RiskScoreValidationError)
        require_keys(data, _WEIGHT_FIELDS, "RiskWeights", RiskScoreValidationError)
        reject_unknown_keys(data, _RISK_WEIGHT_KEYS, "RiskWeights", RiskScoreValidationError)
        return cls(
            security=data["security"],
            operational=data["operational"],
            compliance=data["compliance"],
            financial=data["financial"],
        )


DEFAULT_RISK_WEIGHTS = RiskWeights(
    security=0.35,
    operational=0.25,
    compliance=0.25,
    financial=0.15,
)


@dataclass(frozen=True, kw_only=True)
class RiskScore:
    """Immutable risk score across four dimensions with a computed weighted overall score.

    Callers provide the four risk dimensions and a RiskWeights instance.
    overall_risk is computed automatically from the weighted formula and must not be
    passed as a constructor argument.
    """

    security_risk: float
    operational_risk: float
    compliance_risk: float
    financial_risk: float
    weights: RiskWeights
    # Computed from the four dimensions and weights in __post_init__. Not an init parameter.
    overall_risk: float = field(init=False, default=0.0)

    def __post_init__(self) -> None:
        for name in _RISK_DIMENSION_FIELDS:
            _validate_numeric_field("RiskScore", name, getattr(self, name))
        if not isinstance(self.weights, RiskWeights):
            raise RiskScoreValidationError(
                f"RiskScore.weights must be a RiskWeights instance, "
                f"got {type(self.weights).__name__!r}"
            )
        computed = (
            self.security_risk * self.weights.security
            + self.operational_risk * self.weights.operational
            + self.compliance_risk * self.weights.compliance
            + self.financial_risk * self.weights.financial
        )
        if computed < 0.0 - _OVERALL_RISK_TOLERANCE or computed > 1.0 + _OVERALL_RISK_TOLERANCE:
            raise RiskScoreValidationError(
                f"Computed overall_risk must be between 0.0 and 1.0, got {computed!r}"
            )
        # frozen=True requires object.__setattr__ to set computed fields in __post_init__
        object.__setattr__(self, "overall_risk", computed)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible dictionary representation."""
        return {
            "security_risk": self.security_risk,
            "operational_risk": self.operational_risk,
            "compliance_risk": self.compliance_risk,
            "financial_risk": self.financial_risk,
            "weights": self.weights.to_dict(),
            "overall_risk": self.overall_risk,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RiskScore:
        """Construct a RiskScore from a plain dictionary.

        overall_risk is recomputed from the dimensions and weights — the value in
        ``data`` (if present) is ignored.
        """
        ensure_mapping("RiskScore", data, RiskScoreValidationError)
        require_keys(
            data,
            _RISK_DIMENSION_FIELDS + ("weights",),
            "RiskScore",
            RiskScoreValidationError,
        )
        reject_unknown_keys(data, _RISK_SCORE_KEYS, "RiskScore", RiskScoreValidationError)
        return cls(
            security_risk=data["security_risk"],
            operational_risk=data["operational_risk"],
            compliance_risk=data["compliance_risk"],
            financial_risk=data["financial_risk"],
            weights=RiskWeights.from_dict(data["weights"]),
        )

    def to_json(self) -> str:
        """Serialize to a JSON string."""
        return json.dumps(self.to_dict())

    @classmethod
    def from_json(cls, raw: str) -> RiskScore:
        """Deserialize from a JSON string."""
        return cls.from_dict(json.loads(raw))
