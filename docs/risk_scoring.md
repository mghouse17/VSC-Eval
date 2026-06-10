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

---

## Risk Scoring Engine

`calculate_risk_score` in `risk_engine.py` computes all four dimension values deterministically from an `Action` and returns a fully-validated `RiskScore`. It uses `RISK_ENGINE_WEIGHTS` (not `DEFAULT_RISK_WEIGHTS`).

```python
from voscus.engine import calculate_risk_score

score = calculate_risk_score(
    action,
    policy_violation=True,
    services_affected=8,
    users_affected=200_000,
)
print(score.overall_risk)   # weighted sum
print(score.financial_risk) # available but zero-weighted
```

### Engine Weights

```python
RISK_ENGINE_WEIGHTS = RiskWeights(
    security=0.15,
    operational=0.80,
    compliance=0.05,
    financial=0.00,
)
```

Operational risk dominates the overall score. `financial=0.00` means financial risk is **computed and stored** in the `RiskScore` but does not affect `overall_risk` under these weights. It is reserved for future connector enrichment where financial loss data is available.

### Security Risk Signals

`calculate_security_risk(action)` — additive, capped at 1.0.

| Signal | Trigger | Contribution |
|--------|---------|-------------|
| `payload["secrets_detected"]` | `is True` (identity) | +0.95 |
| `payload["ssl_disabled"]` | `is True` | +0.90 |
| `payload["permission_escalation"]` | `is True` | +0.80 |
| `action.action_type` | `== "permission_grant"` | +0.80 |

**Only boolean `True` triggers each payload signal.** The string `"true"` and integer `1` do not trigger.

### Operational Risk Signals

`calculate_operational_risk(action, services_affected=0, users_affected=0)` — additive, capped at 1.0.

| Signal | Trigger | Contribution |
|--------|---------|-------------|
| Production environment | `context.environment` or `payload["environment"]` (case-insensitive) in `{"production", "prod"}` | +0.30 |
| Wide blast radius | `services_affected > 5` (exactly 5 does NOT trigger) | +0.30 |
| Irreversibility | `not action.reversibility.is_reversible` | +0.40 |
| Large user impact | `users_affected > 100_000` (exactly 100,000 does NOT trigger) | +0.20 |

### Compliance Risk

`calculate_compliance_risk(policy_violation=False)` — binary.

| `policy_violation` | Result |
|-------------------|--------|
| `True` | 0.70 |
| `False` | 0.00 |
| non-bool | raises `RiskEngineError` |

### Financial Risk

`calculate_financial_risk(action)` — banking-only, capped at 1.0.

| Condition | Result |
|-----------|--------|
| `action.target_system.lower() != "banking"` | 0.00 |
| `"expected_loss"` absent or `None` | 0.00 |
| valid `expected_loss` | `min(expected_loss / 500_000, 1.0)` |
| bool / non-numeric / negative `expected_loss` | raises `RiskEngineError` |

Target system match is **case-insensitive** (`"BANKING"`, `"Banking"` all match).

**Financial risk is zero-weighted.** A banking action with `expected_loss=1_000_000` produces `financial_risk=1.0` but this does not change `overall_risk` under `RISK_ENGINE_WEIGHTS`. The raw dimension value is accessible on the `RiskScore` object for downstream use.

### Engine Validation Rules

| Input | Constraint | Error |
|-------|-----------|-------|
| `action` (all public calculators) | must be `Action` instance | `RiskEngineError` |
| `services_affected` | non-bool `int >= 0` | `RiskEngineError` |
| `users_affected` | non-bool `int >= 0` | `RiskEngineError` |
| `policy_violation` | must be `bool` — integer `1` rejected | `RiskEngineError` |
| `payload["expected_loss"]` | non-bool `int \| float >= 0` | `RiskEngineError` |

### Current Limitations

- **Deterministic heuristics only** — no ML, no LLM, no calibration from historical data.
- **No external enrichment** — signals come only from the Action and caller-supplied counts.
- **No historical baseline** — risk is computed in isolation; no per-agent or per-target trend.
- **Financial risk applies to banking only** — `expected_loss` must be supplied by the connector payload; other domains return `financial_risk=0.0`.
- **Financial risk is zero-weighted** — the financial dimension does not affect `overall_risk` under `RISK_ENGINE_WEIGHTS` until weights are updated.

---

## Future Extension Points

- **Confidence scores** — a `confidence: float` field on `RiskScore` to indicate how reliable the individual dimension scores are
- **Dimension metadata** — structured explanation of why each dimension received its score (e.g., which policy conditions contributed)
- **Configurable weight profiles** — named weight profiles beyond `DEFAULT_RISK_WEIGHTS` for different deployment contexts (e.g., a compliance-heavy financial services profile)
- **Score history** — a time-series of `RiskScore` values for the same action as evidence accumulates
