"""Tests for RiskScore and RiskWeights data structures."""

import json

import pytest
from dataclasses import FrozenInstanceError

from voscus.engine.risk_score import (
    DEFAULT_RISK_WEIGHTS,
    RiskScore,
    RiskScoreValidationError,
    RiskWeights,
)


def _make_weights(**overrides) -> RiskWeights:
    defaults = {
        "security": 0.35,
        "operational": 0.25,
        "compliance": 0.25,
        "financial": 0.15,
    }
    defaults.update(overrides)
    return RiskWeights(**defaults)


def _make_score(**overrides) -> RiskScore:
    defaults = {
        "security_risk": 0.5,
        "operational_risk": 0.3,
        "compliance_risk": 0.1,
        "financial_risk": 0.1,
        "weights": DEFAULT_RISK_WEIGHTS,
    }
    defaults.update(overrides)
    return RiskScore(**defaults)


# ---------------------------------------------------------------------------
# RiskWeights — construction and validation
# ---------------------------------------------------------------------------


def test_valid_risk_weights_creation():
    weights = _make_weights()

    assert weights.security == 0.35
    assert weights.operational == 0.25
    assert weights.compliance == 0.25
    assert weights.financial == 0.15


def test_risk_weights_are_frozen():
    weights = _make_weights()

    with pytest.raises(FrozenInstanceError):
        weights.security = 0.5  # type: ignore[misc]


def test_risk_weights_sum_not_one_raises():
    with pytest.raises(RiskScoreValidationError, match="sum to 1.0"):
        RiskWeights(security=0.4, operational=0.3, compliance=0.2, financial=0.2)


def test_risk_weights_sum_slightly_off_raises():
    # 0.10001 + 0.3 + 0.3 + 0.3 = 1.00001 — exceeds 1e-9 tolerance
    with pytest.raises(RiskScoreValidationError, match="sum to 1.0"):
        RiskWeights(security=0.10001, operational=0.3, compliance=0.3, financial=0.3)


def test_risk_weight_above_one_raises():
    with pytest.raises(RiskScoreValidationError, match="between 0.0 and 1.0"):
        RiskWeights(security=1.1, operational=0.0, compliance=0.0, financial=0.0)


def test_risk_weight_below_zero_raises():
    with pytest.raises(RiskScoreValidationError, match="between 0.0 and 1.0"):
        RiskWeights(security=-0.1, operational=0.4, compliance=0.4, financial=0.3)


def test_boolean_weight_raises():
    with pytest.raises(RiskScoreValidationError, match="bool"):
        RiskWeights(  # type: ignore[arg-type]
            security=True,
            operational=0.25,
            compliance=0.25,
            financial=0.15,
        )


def test_non_numeric_weight_raises():
    with pytest.raises(RiskScoreValidationError, match="numeric"):
        RiskWeights(  # type: ignore[arg-type]
            security="high",
            operational=0.25,
            compliance=0.25,
            financial=0.25,
        )


def test_risk_weights_zero_weight_is_valid():
    # A dimension with weight 0.0 is allowed — it simply does not contribute.
    weights = RiskWeights(security=0.0, operational=0.5, compliance=0.3, financial=0.2)

    assert weights.security == 0.0


# ---------------------------------------------------------------------------
# RiskWeights — serialization
# ---------------------------------------------------------------------------


def test_risk_weights_to_dict_round_trip():
    weights = _make_weights()

    recovered = RiskWeights.from_dict(weights.to_dict())

    assert recovered == weights


def test_risk_weights_to_dict_is_json_serializable():
    d = _make_weights().to_dict()

    assert json.loads(json.dumps(d)) == d


# ---------------------------------------------------------------------------
# DEFAULT_RISK_WEIGHTS
# ---------------------------------------------------------------------------


def test_default_weights_sum_to_one():
    total = (
        DEFAULT_RISK_WEIGHTS.security
        + DEFAULT_RISK_WEIGHTS.operational
        + DEFAULT_RISK_WEIGHTS.compliance
        + DEFAULT_RISK_WEIGHTS.financial
    )

    assert abs(total - 1.0) < 1e-9


def test_default_weights_exact_values():
    assert DEFAULT_RISK_WEIGHTS.security == 0.35
    assert DEFAULT_RISK_WEIGHTS.operational == 0.25
    assert DEFAULT_RISK_WEIGHTS.compliance == 0.25
    assert DEFAULT_RISK_WEIGHTS.financial == 0.15


# ---------------------------------------------------------------------------
# RiskScore — construction and validation
# ---------------------------------------------------------------------------


def test_valid_risk_score_creation():
    score = _make_score()

    assert score.security_risk == 0.5
    assert score.operational_risk == 0.3
    assert score.compliance_risk == 0.1
    assert score.financial_risk == 0.1
    assert isinstance(score.weights, RiskWeights)


def test_overall_risk_is_computed_correctly():
    weights = RiskWeights(security=0.4, operational=0.3, compliance=0.2, financial=0.1)
    score = RiskScore(
        security_risk=0.8,
        operational_risk=0.6,
        compliance_risk=0.4,
        financial_risk=0.2,
        weights=weights,
    )

    # 0.8*0.4 + 0.6*0.3 + 0.4*0.2 + 0.2*0.1 = 0.32 + 0.18 + 0.08 + 0.02 = 0.60
    assert abs(score.overall_risk - 0.60) < 1e-9


def test_overall_risk_not_an_init_parameter():
    with pytest.raises(TypeError):
        RiskScore(  # type: ignore[call-arg]
            security_risk=0.5,
            operational_risk=0.3,
            compliance_risk=0.1,
            financial_risk=0.1,
            weights=DEFAULT_RISK_WEIGHTS,
            overall_risk=0.5,
        )


def test_risk_score_is_frozen():
    score = _make_score()

    with pytest.raises(FrozenInstanceError):
        score.security_risk = 0.9  # type: ignore[misc]


def test_risk_dimension_above_one_raises():
    with pytest.raises(RiskScoreValidationError, match="between 0.0 and 1.0"):
        _make_score(security_risk=1.1)


def test_risk_dimension_below_zero_raises():
    with pytest.raises(RiskScoreValidationError, match="between 0.0 and 1.0"):
        _make_score(operational_risk=-0.01)


def test_boolean_risk_dimension_raises():
    with pytest.raises(RiskScoreValidationError, match="bool"):
        _make_score(security_risk=True)  # type: ignore[arg-type]


def test_non_numeric_risk_dimension_raises():
    with pytest.raises(RiskScoreValidationError, match="numeric"):
        _make_score(compliance_risk="medium")  # type: ignore[arg-type]


def test_invalid_weights_type_raises():
    with pytest.raises(RiskScoreValidationError, match="RiskWeights"):
        RiskScore(
            security_risk=0.5,
            operational_risk=0.3,
            compliance_risk=0.1,
            financial_risk=0.1,
            weights={"security": 0.35, "operational": 0.25, "compliance": 0.25, "financial": 0.15},  # type: ignore[arg-type]
        )


def test_zero_risk_score_overall_is_zero():
    score = RiskScore(
        security_risk=0.0,
        operational_risk=0.0,
        compliance_risk=0.0,
        financial_risk=0.0,
        weights=DEFAULT_RISK_WEIGHTS,
    )

    assert score.overall_risk == 0.0


def test_max_risk_score_overall_is_one():
    score = RiskScore(
        security_risk=1.0,
        operational_risk=1.0,
        compliance_risk=1.0,
        financial_risk=1.0,
        weights=DEFAULT_RISK_WEIGHTS,
    )

    assert abs(score.overall_risk - 1.0) < 1e-9


def test_overall_risk_uses_weights_proportionally():
    # Only security_risk is non-zero; overall must equal security_risk * security_weight.
    weights = RiskWeights(security=1.0, operational=0.0, compliance=0.0, financial=0.0)
    score = RiskScore(
        security_risk=0.75,
        operational_risk=0.0,
        compliance_risk=0.0,
        financial_risk=0.0,
        weights=weights,
    )

    assert abs(score.overall_risk - 0.75) < 1e-9


# ---------------------------------------------------------------------------
# RiskScore — serialization
# ---------------------------------------------------------------------------


def test_to_dict_is_json_serializable():
    d = _make_score().to_dict()
    serialized = json.dumps(d)

    parsed = json.loads(serialized)
    assert "overall_risk" in parsed
    assert "weights" in parsed


def test_to_json_returns_valid_json():
    raw = _make_score().to_json()
    parsed = json.loads(raw)

    assert "security_risk" in parsed
    assert "operational_risk" in parsed
    assert "compliance_risk" in parsed
    assert "financial_risk" in parsed
    assert "overall_risk" in parsed
    assert "weights" in parsed


def test_from_dict_recreates_equivalent_object():
    original = _make_score()

    recovered = RiskScore.from_dict(original.to_dict())

    assert recovered == original
    assert abs(recovered.overall_risk - original.overall_risk) < 1e-9


def test_risk_weights_from_dict_rejects_non_dict():
    with pytest.raises(RiskScoreValidationError, match="RiskWeights must be a dictionary"):
        RiskWeights.from_dict("bad")  # type: ignore[arg-type]


def test_risk_weights_from_dict_rejects_missing_key():
    with pytest.raises(RiskScoreValidationError, match="Missing required RiskWeights field"):
        RiskWeights.from_dict({"security": 0.25, "operational": 0.25, "compliance": 0.25})


def test_risk_weights_from_dict_rejects_unknown_key():
    data = {"security": 0.25, "operational": 0.25, "compliance": 0.25, "financial": 0.25}
    data["extra"] = 0.0

    with pytest.raises(RiskScoreValidationError, match="Unknown RiskWeights field"):
        RiskWeights.from_dict(data)


def test_risk_score_from_dict_rejects_non_dict():
    with pytest.raises(RiskScoreValidationError, match="RiskScore must be a dictionary"):
        RiskScore.from_dict("bad")  # type: ignore[arg-type]


def test_risk_score_from_dict_rejects_missing_key():
    data = {
        "security_risk": 0.1,
        "operational_risk": 0.1,
        "compliance_risk": 0.1,
        "financial_risk": 0.1,
    }

    with pytest.raises(RiskScoreValidationError, match="Missing required RiskScore field"):
        RiskScore.from_dict(data)


def test_risk_score_from_dict_rejects_unknown_key():
    data = {
        "security_risk": 0.1,
        "operational_risk": 0.1,
        "compliance_risk": 0.1,
        "financial_risk": 0.1,
        "weights": DEFAULT_RISK_WEIGHTS.to_dict(),
        "extra": 0.0,
    }

    with pytest.raises(RiskScoreValidationError, match="Unknown RiskScore field"):
        RiskScore.from_dict(data)


def test_risk_score_from_dict_rejects_invalid_nested_weights_shape():
    data = {
        "security_risk": 0.1,
        "operational_risk": 0.1,
        "compliance_risk": 0.1,
        "financial_risk": 0.1,
        "weights": [],
    }

    with pytest.raises(RiskScoreValidationError, match="RiskWeights must be a dictionary"):
        RiskScore.from_dict(data)


def test_from_dict_ignores_tampered_overall_risk():
    d = _make_score().to_dict()
    d["overall_risk"] = 9999.0  # tampered — must be ignored and recomputed

    recovered = RiskScore.from_dict(d)

    assert 0.0 <= recovered.overall_risk <= 1.0


def test_from_json_recreates_equivalent_object():
    original = _make_score()

    recovered = RiskScore.from_json(original.to_json())

    assert recovered == original


def test_to_dict_overall_risk_matches_computed():
    score = _make_score()
    d = score.to_dict()

    assert abs(d["overall_risk"] - score.overall_risk) < 1e-9


# ---------------------------------------------------------------------------
# Public API — package-level exports
# ---------------------------------------------------------------------------


def test_symbols_are_exported_from_package():
    from voscus.engine import (  # noqa: PLC0415
        DEFAULT_RISK_WEIGHTS,
        RiskScore,
        RiskScoreValidationError,
        RiskWeights,
    )

    assert RiskScore is not None
    assert RiskWeights is not None
    assert RiskScoreValidationError is not None
    assert DEFAULT_RISK_WEIGHTS is not None
