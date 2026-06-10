# Risk Scoring

Voscus Core uses a structured risk score to quantify how dangerous an agent action is before and after policy evaluation. The score is deterministic, immutable, and fully serializable.

No LLM. No network calls. Every score is reproducible given the same inputs.

---

## Purpose

A policy evaluation produces a binary gate: BLOCK, ESCALATE, WARN, or ALLOW. Risk scoring adds a continuous signal: *how risky is this action across four independent dimensions?* This signal is used downstream by the Risk Scoring Engine to produce a calibrated overall risk score that drives audit priority, escalation urgency, and operational dashboards.

---

## Four Risk Dimensions

| Dimension | Field | What it measures |
|---|---|---|
| Security | `security_risk` | Probability of a security incident — credential exposure, privilege escalation, lateral movement |
| Operational | `operational_risk` | Blast radius and reversibility — destructive mutations, production targeting, wide scope |
| Compliance | `compliance_risk` | Regulatory and policy violation risk — PII access, audit requirements, governance controls |
| Financial | `financial_risk` | Financial impact — bulk data mutations, cost-bearing operations, billing-affecting changes |

Each dimension is a `float` in `[0.0, 1.0]`.

---

## Default Weights

The default weight set reflects the relative importance of each dimension for general-purpose agent governance:

| Dimension | Default Weight | Rationale |
|---|---|---|
| Security | 0.35 | Highest priority — security incidents have the broadest consequences |
| Operational | 0.25 | Second priority — irreversible or wide-blast actions demand early escalation |
| Compliance | 0.25 | Equal to operational — regulatory requirements are non-negotiable |
| Financial | 0.15 | Lower priority — financial impact is often bounded and recoverable |

```python
DEFAULT_RISK_WEIGHTS = RiskWeights(
    security=0.35,
    operational=0.25,
    compliance=0.25,
    financial=0.15,
)
```

Weights must sum to exactly 1.0 (within a tolerance of 1e-9).

---

## Weighted Overall Formula

```
overall_risk = (
    security_risk  * weights.security
    + operational_risk * weights.operational
    + compliance_risk  * weights.compliance
    + financial_risk   * weights.financial
)
```

`overall_risk` is computed automatically at construction time. It cannot be provided by the caller. Because `RiskScore` is a frozen dataclass, the computed value is set via `object.__setattr__` in `__post_init__`.

---

## Data Structures

### `RiskWeights`

```python
@dataclass(frozen=True, kw_only=True)
class RiskWeights:
    security: float
    operational: float
    compliance: float
    financial: float
```

Serialization: `to_dict()` / `from_dict()`

### `RiskScore`

```python
@dataclass(frozen=True, kw_only=True)
class RiskScore:
    security_risk: float
    operational_risk: float
    compliance_risk: float
    financial_risk: float
    weights: RiskWeights
    overall_risk: float  # computed — not an init parameter
```

Serialization: `to_dict()` / `from_dict()` / `to_json()` / `from_json()`

`from_dict()` and `from_json()` ignore any `overall_risk` value present in the source — it is always recomputed.

---

## Validation Rules

### RiskWeights

| Rule | Error |
|---|---|
| Each weight must be numeric | `RiskScoreValidationError` |
| Booleans are not valid weights | `RiskScoreValidationError` |
| Each weight must be in `[0.0, 1.0]` | `RiskScoreValidationError` |
| Weights must sum to `1.0` (tolerance: `1e-9`) | `RiskScoreValidationError` |

### RiskScore

| Rule | Error |
|---|---|
| Each dimension must be numeric | `RiskScoreValidationError` |
| Booleans are not valid dimension values | `RiskScoreValidationError` |
| Each dimension must be in `[0.0, 1.0]` | `RiskScoreValidationError` |
| `weights` must be a `RiskWeights` instance | `RiskScoreValidationError` |
| Computed `overall_risk` must be in `[0.0, 1.0]` | `RiskScoreValidationError` |

A weight of exactly `0.0` is valid — it means the dimension does not contribute to the overall score for that configuration.

---

## Bounds

| Bound | Value | Purpose |
|---|---|---|
| Risk dimension range | `[0.0, 1.0]` | Each dimension is a probability-like score |
| Weight range | `[0.0, 1.0]` | Each weight is a non-negative contribution factor |
| Weights sum tolerance | `1e-9` | Floating-point tolerance for sum-to-one check |
| Overall risk range | `[0.0, 1.0]` | Guaranteed by valid inputs; validated as a belt-and-suspenders check |

---

## Current Limitation

**This task defines the data structures only.** `RiskScore` and `RiskWeights` are pure containers with validation and serialization. There is no scoring heuristic yet — no logic that takes an `Action` and produces a `RiskScore`. That is the responsibility of the Risk Scoring Engine, which is the next component.

The data structures are intentionally decoupled from scoring logic so the schema is stable before heuristics are built on top of it.

---

## Future Extension Points

- **Confidence scores** — a `confidence: float` field on `RiskScore` to indicate how reliable the individual dimension scores are
- **Dimension metadata** — structured explanation of why each dimension received its score (e.g., which policy conditions contributed)
- **Configurable weight profiles** — named weight profiles beyond `DEFAULT_RISK_WEIGHTS` for different deployment contexts (e.g., a compliance-heavy financial services profile)
- **Score history** — a time-series of `RiskScore` values for the same action as evidence accumulates
