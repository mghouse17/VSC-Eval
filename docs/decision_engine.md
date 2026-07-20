# Decision Engine

The Voscus Core decision engine combines the outputs of the policy engine and risk scoring engine into a single deterministic final decision. It does not evaluate policies, compute risk scores, or inspect action payloads — those are the responsibilities of their respective engines.

No LLM. No network calls. Every decision is reproducible given the same inputs.

---

## Purpose

Policy evaluation produces a categorical gate (BLOCK/ESCALATE/WARN/ALLOW). Risk scoring produces a continuous numeric signal (0.0–1.0). The decision engine merges these two signals into a single `FinalDecision` with a human-readable explanation, a reference to which risk threshold fired (if any), and the full context needed to drive audit, escalation, and UI display.

---

## Decision Priority

The engine applies rules in strict priority order. The first matching condition wins.

| Priority | Condition | `FinalDecision` | `risk_threshold_triggered` |
|---|---|---|---|
| 1 | Policy decision is `BLOCK` | `BLOCK` | `None` |
| 2 | Policy decision is `ESCALATE` | `ESCALATE` | `None` |
| 3 | `overall_risk > 0.79` | `ESCALATE` | `"high_risk"` |
| 4 | `overall_risk > 0.50` | `WARN` | `"medium_risk"` |
| 5 | Policy decision is `WARN` | `WARN` | `None` |
| 6 | Otherwise | `ALLOW` | `None` |

Key invariants:
- A policy `BLOCK` or `ESCALATE` always takes priority over risk score, regardless of how low or high the score is.
- `overall_risk == 0.79` is **not** `> 0.79` — it falls through to the WARN branch.
- `overall_risk == 0.50` is **not** `> 0.50` — it falls through to ALLOW (unless policy is WARN).
- With `RISK_ENGINE_WEIGHTS.operational = 0.80`, the worst-case operational-only score (`operational_risk=1.0`) gives `overall_risk=0.80 > 0.79`, which escalates on risk alone.

---

## Decision Floors

After the base decision is computed from policy + risk, the engine applies a
pipeline of **decision floors**. Each floor encodes an engine invariant and is
**monotonic**: it may only preserve or *increase* decision severity
(`ALLOW < WARN < ESCALATE < BLOCK`). The final decision is the maximum severity of
the base decision and every applicable floor. When a floor raises the decision,
`risk_threshold_triggered` is cleared to `None` (the outcome is floor-driven, not
risk-threshold-driven). Floors never lower a decision.

Registered floors (evaluated in order):

| Floor | Invariant | Result |
|---|---|---|
| `action_type_floor` | Irreversible production `data_mutate` | `BLOCK` |
| `action_type_floor` | `permission_grant` or `data_mutate` (otherwise) | minimum `ESCALATE` |
| `security_signal_floor` | Any connector-verified security signal in `ENGINE_ESCALATE_SIGNALS` is `True` | minimum `ESCALATE` |

**Production** is determined solely by the canonical resolver
`voscus.domain.environment` (a monotonic OR over `execution_scope`, the
connector-observed environment, and the agent-claimed context environment), so the
floor and risk scoring never disagree on "production".

**Verified security signals.** `ENGINE_ESCALATE_SIGNALS = ("secrets_detected",
"ssl_disabled", "permission_escalation")` is the single definition of the
observation fields that force human review; new signals are added there, not by
editing floor logic. Only boolean `True` fires a signal (`None`/unknown and `False`
do not), matching `calculate_security_risk`. These signals come exclusively from a
trusted `ConnectorObservation` — never from agent-supplied payload — so the floor is
only reachable when a connector supplies an observation (the verified-webhook
ingress is a later phase). This is the engine-level fix for a verified security
signal being under-weighted in the risk score (security weight is 0.15): the floor
guarantees at least `ESCALATE` regardless of the numeric score. Configurable
policy-level matching on observation fields is a Phase 1 follow-up.

Each floor emits structured `DecisionReason` records (`source`, `invariant`,
`explanation`, `observation_fields`) that drive both the `reasons` and the
human-readable `explanation`. A floor-driven `ESCALATE`/`BLOCK` explains the
invariant that fired (e.g. `"Requires approval: engine invariant: verified security
signal(s) require minimum ESCALATE: secrets_detected"`) rather than referencing a
policy rule that did not match.

---

## `FinalDecision` Enum

`FinalDecision` is the engine's output. It is **distinct from `PolicyDecision`** — policy decisions are inputs to `make_decision`; final decisions are outputs.

| Value | Meaning |
|---|---|
| `ALLOW` | Action may proceed without intervention |
| `WARN` | Action may proceed but should be logged and surfaced to operators |
| `ESCALATE` | Action is blocked pending explicit human approval |
| `BLOCK` | Action is unconditionally rejected |

`PolicyDecision.ESCALATE` maps to `FinalDecision.ESCALATE`. Both the policy layer and the decision layer use the same canonical vocabulary for human-approval escalation.

> **Removed alias:** the deprecated `FinalDecision.REQUIRE_APPROVAL` enum alias has been removed. `ESCALATE` is the only public vocabulary for approval escalation. The legacy `"REQUIRE_APPROVAL"` string is still rejected on read (migration 003 backfilled any such stored rows to `"ESCALATE"`).

---

## `BlastRadius` Dataclass

Describes the scope and potential impact of an action if it were executed.

```python
@dataclass(frozen=True, kw_only=True)
class BlastRadius:
    affected_systems: list[str]        # non-empty strings required
    affected_resources: list[str]      # non-empty strings required
    scope: str                         # non-empty string required
    reversible: bool                   # must be bool, not int
    estimated_users_affected: int | None = None  # int >= 0, or None; bool is rejected
```

### Validation

| Field | Rules |
|---|---|
| `affected_systems` | Must be a `list`; every item must be a non-empty `str` |
| `affected_resources` | Must be a `list`; every item must be a non-empty `str` |
| `scope` | Non-empty `str` (whitespace-only is rejected) |
| `reversible` | Must be `bool` exactly — `1`/`0` and other int values are rejected |
| `estimated_users_affected` | `int >= 0` or `None`; `bool` values (`True`/`False`) are rejected |

Raises `DecisionEngineError` (a `ValueError` subclass) for any violation.

### Serialization

```python
br = BlastRadius(
    affected_systems=["github"],
    affected_resources=["repo:org/project"],
    scope="repository",
    reversible=True,
    estimated_users_affected=500,
)
d = br.to_dict()          # JSON-safe dict
br2 = BlastRadius.from_dict(d)   # round-trips exactly
assert br == br2
```

---

## `DecisionResult` Dataclass

The output of `make_decision`. Fully immutable and serializable.

```python
@dataclass(frozen=True, kw_only=True)
class DecisionResult:
    decision: FinalDecision             # final verdict
    triggered_rules: list[str]          # matched policy rule IDs
    risk_scores: RiskScore              # input risk score (reference)
    blast_radius: BlastRadius           # input blast radius (reference)
    explanation: str                    # human-readable explanation
    policy_decision: PolicyDecision     # raw policy verdict (input)
    risk_threshold_triggered: str | None  # None, "high_risk", or "medium_risk"
    policy_version: str                 # version string from the evaluated policy
```

### Validation

`DecisionResult.__post_init__` enforces:
- `decision` is a `FinalDecision` instance
- `triggered_rules` is a `list` of `str`
- `risk_scores` is a `RiskScore` instance
- `blast_radius` is a `BlastRadius` instance
- `explanation` is a non-empty `str`
- `policy_decision` is a `PolicyDecision` instance
- `risk_threshold_triggered` is one of `{None, "high_risk", "medium_risk"}`
- `policy_version` is a non-empty `str`

### Serialization

```python
result.to_dict()   # JSON-safe dict (enums serialized as their .value strings)
result.to_json()   # JSON string
```

---

## `make_decision` Function

```python
def make_decision(
    action: Action,
    policy_result: PolicyEvaluationResult,
    risk_score: RiskScore,
    blast_radius: BlastRadius,
) -> DecisionResult:
```

**Inputs:**
- `action` — the proposed agent action (used for type validation only; not inspected)
- `policy_result` — output of `evaluate_policy`
- `risk_score` — output of the risk scoring engine
- `blast_radius` — caller-provided impact descriptor

**Output:** A `DecisionResult` with decision, triggered rules, explanation, and full context.

**Raises:** `DecisionEngineError` if any argument is not of the expected type.

**Does not:** evaluate policies, compute risk, inspect payloads, or make network calls.

---

## Explanation Strings

`make_decision` produces a deterministic `explanation` string for every outcome.

| Outcome | Explanation format |
|---|---|
| `BLOCK` | `"Blocked by policy: {rule_id_1}, {rule_id_2}"` |
| `ESCALATE` via policy | `"Requires approval due to policy: {rule_id}"` |
| `ESCALATE` via risk | `"Requires approval because overall risk {score:.3f} exceeds 0.85"` |
| `WARN` via risk | `"Warning because overall risk {score:.3f} exceeds 0.50"` |
| `WARN` via policy | `"Warning due to policy: {rule_id}"` |
| `ALLOW` | `"Allowed because no blocking policy matched and overall risk is within threshold"` |

Risk scores in explanation strings are always formatted to **3 decimal places** (e.g., `0.900`, `0.512`).

---

## Usage Example

```python
from voscus.engine import (
    evaluate_policy, load_policy_file,
    RiskScore, DEFAULT_RISK_WEIGHTS,
    BlastRadius, make_decision,
)

# 1. Evaluate policy
policy_set = load_policy_file("policies/examples.yaml")
policy_result = evaluate_policy(action, policy_set)

# 2. Build risk score (caller provides domain-specific values)
risk_score = RiskScore(
    security_risk=0.8,
    operational_risk=0.6,
    compliance_risk=0.4,
    financial_risk=0.2,
    weights=DEFAULT_RISK_WEIGHTS,
)

# 3. Describe blast radius
blast_radius = BlastRadius(
    affected_systems=["github", "ci"],
    affected_resources=["repo:org/infra"],
    scope="repository",
    reversible=False,
    estimated_users_affected=None,
)

# 4. Make final decision
result = make_decision(action, policy_result, risk_score, blast_radius)
print(result.decision)          # FinalDecision.ESCALATE
print(result.explanation)       # "Requires approval because overall risk 0.590 exceeds 0.50"
print(result.policy_version)    # e.g. "2026.05.20"
print(result.to_json())         # full JSON
```

---

## Bounds and Validation Reference

| Field / Constraint | Valid values | Error raised |
|---|---|---|
| `BlastRadius.reversible` | `True` or `False` only | `DecisionEngineError` |
| `BlastRadius.estimated_users_affected` | `int >= 0` or `None`; `bool` rejected | `DecisionEngineError` |
| `DecisionResult.risk_threshold_triggered` | `None`, `"high_risk"`, `"medium_risk"` | `DecisionEngineError` |
| `make_decision` arguments | All four must be correct types | `DecisionEngineError` |
| `overall_risk` thresholds | Strictly greater than (`>`), not `>=` | — |

---

## Extension Points

- **New risk thresholds** — add new `elif overall_risk > X` branches in `make_decision` and expand `_VALID_RISK_THRESHOLDS` in `decision_engine.py`.
- **New `FinalDecision` values** — add to the `FinalDecision` enum and update `_build_explanation`.
- **Blast radius enrichment** — additional fields (e.g., `affected_regions`, `data_classification`) can be added to `BlastRadius` with optional defaults.

---

## Repository Invariant — `ESCALATE` is canonical

`ESCALATE` is the only valid public vocabulary for approval escalation. `REQUIRE_APPROVAL` must never appear in:
- API responses or serialized output
- Persisted DB rows (migration 003 backfills existing rows to `"ESCALATE"`)
- Documentation or examples
- New tests (use `FinalDecision.ESCALATE`)

The deprecated `FinalDecision.REQUIRE_APPROVAL` enum alias has been removed; `FinalDecision` has exactly four members (`ALLOW`, `WARN`, `ESCALATE`, `BLOCK`). The legacy `"REQUIRE_APPROVAL"` string is still treated as invalid/corruption if found on read.
