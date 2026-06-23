# Trust Boundary — Voscus Core

## Repository Invariant

> **No engine may trust risk-relevant values from `action.payload`.**
>
> Any new risk-relevant field introduced in future must explicitly declare:
> - Trusted source (must be `ConnectorObservation` or an action structural field)
> - Provenance model (how was this independently verified?)
> - Conservative fallback behaviour when no observation is available
> - Regression tests preventing the field from being sourced from payload

Payload is for: policy pattern-matching (e.g. `raw_action`, `branch`), raw metadata, and audit logging. **Never a trusted risk input.**

**Success criterion:** It must be impossible for an adversarial agent to reduce its own risk score or blast-radius estimate by lying in `action.payload`.

---

## Why This Matters

Voscus Core governs what an agent *claims* it is doing. Without a trust boundary, an adversarial or careless agent can lower its own risk score by omitting or falsifying fields:

| Attack | Example |
|--------|---------|
| Claim staging environment | `payload["environment"] = "staging"` while acting on production |
| Omit secrets detection | omit `secrets_detected` from payload to avoid +0.95 security risk |
| Understate services | list 1 of 20 affected services to stay below the "organization" scope |
| Self-report reversibility | `payload["is_reversible"] = true` for a DROP TABLE operation |
| Minimize user impact | `payload["users_affected"] = 0` to suppress the +0.20 operational risk |

The `ConnectorObservation` object is the answer: connectors observe these values independently from external system state and supply them through a typed, validated channel that agents cannot forge.

---

## Trust Hierarchy

| Level | Source | Used for | Agent can falsify? |
|-------|--------|----------|--------------------|
| **Highest** | `ConnectorObservation` | All risk-relevant fields | No (connector-derived) |
| **Middle** | `action` structural fields | `action_type`, `execution_scope`, `reversibility`, `context.environment` | Only through schema (validated) |
| **Lowest** | `action.payload` | Policy pattern-matching, metadata, audit | Yes — completely untrusted |

---

## Field Provenance Table

| Field | Old source | New trusted source | Agent can declare in payload? | Affects risk? |
|-------|-----------|-------------------|-------------------------------|---------------|
| `secrets_detected` | `payload` | `ConnectorObservation` | Yes (ignored) | No |
| `ssl_disabled` | `payload` | `ConnectorObservation` | Yes (ignored) | No |
| `permission_escalation` | `payload` | `ConnectorObservation` | Yes (ignored) | No |
| `environment` | `payload` + `context` | `ConnectorObservation` (primary) / `context.environment` (fallback) | payload ignored | No (context only, not payload) |
| `services` | `payload` | `ConnectorObservation` | Yes (ignored) | No |
| `users_affected` | `payload` | `ConnectorObservation` | Yes (ignored) | No |
| `critical` | `payload` | `ConnectorObservation` | Yes (ignored) | No |
| `recovery_time_minutes` | `payload` | `ConnectorObservation` | Yes (ignored) | No |
| `is_reversible` | `payload` (override) | `ConnectorObservation` / `action.reversibility` | payload ignored | No |
| `files_changed` | `payload` | `payload` (path inference only — additive) | Yes | Only additive |
| `target_files` | `payload` | `payload` (path inference only — additive) | Yes | Only additive |
| `raw_action`, `branch`, etc. | `payload` | `payload` (policy matching only) | Yes | Via policy rules only |
| `expected_loss` | `payload` | `payload` (banking only — inflating raises risk only) | Yes | Only additive (banking connector) |

---

## `ConnectorObservation` — The Trust Boundary Object

`ConnectorObservation` is a frozen dataclass in `src/voscus/engine/connector_observation.py`.
Connectors (GitHub, cloud, banking, CI) populate this object from external system state,
independent of what the agent declared in `action.payload`.

```python
from voscus.engine.connector_observation import ConnectorObservation, UNKNOWN_USERS_AFFECTED

obs = ConnectorObservation(
    source="github",                    # connector identifier (required)
    secrets_detected=True,              # from secret scanner
    environment="production",           # from deployment metadata
    services=["auth", "payments"],      # from dependency graph or registry
    users_affected=50_000,              # from traffic telemetry
    is_reversible=True,                 # from WAL / replication state
    critical=False,                     # from SLO/SLA registry
    recovery_time_minutes=30,           # from runbook / historical data
)
```

### Sentinel: `UNKNOWN_USERS_AFFECTED = 0`

When no `ConnectorObservation` is provided, `users_affected` defaults to `UNKNOWN_USERS_AFFECTED` (= `0`). This sentinel means **"unknown"**, not **"verified zero users"**. Future phases will add a `BlastRadiusConfidence` enum to make this distinction machine-readable.

### Conservative fallbacks when no observation is provided

| Signal | Fallback | Rationale |
|--------|----------|-----------|
| Security signals | Not fired | Cannot confirm; `action_type == PERMISSION_GRANT` still fires |
| `environment` | `action.context.environment` | Validated schema field; not payload |
| `is_reversible` | `action.reversibility.is_reversible` | Schema structural field; payload ignored |
| `services` | Path inference → `target_system` | At least the target is counted |
| `users_affected` | `UNKNOWN_USERS_AFFECTED` (= 0) | "Unknown", not "zero" |
| `critical` | Not flagged | `execution_scope == "global"` still triggers critical |
| `recovery_time_minutes` | Heuristic default by difficulty | Safe baseline |

---

## Connector Guidance

Connectors are responsible for populating `ConnectorObservation` from independent system state,
not from agent self-report. Examples:

| Connector | How to observe `secrets_detected` |
|-----------|-----------------------------------|
| GitHub | Run secret scanner on diff before merge; set `True` if leak found |
| Cloud (AWS/GCP/Azure) | Check IAM boundary evaluation; set `True` if credential exposure detected |
| CI (Jenkins/Actions) | Scan build artifacts; set `True` if secrets found in logs |

**Phase 0 limitation:** There is no runtime enforcement that the connector actually observed
these values independently. The trust guarantee is architectural: only `ConnectorObservation`
values flow into risk/blast-radius calculations. Future phases may add attestation or
cryptographic verification of connector provenance.

---

## Policy Trust Note

Policy conditions (e.g. `raw_action == "force_push"`, `branch == "main"`) still read `action.payload`.
This is intentional: policy matching is a binary gate (BLOCK/ALLOW/WARN) that operates on
agent-declared intent. An agent that lies about `raw_action` would bypass its own governance rules,
which is a self-defeating attack.

Risk and blast-radius engines are the adversarial surface: here, truthful data matters because
these scores drive approval thresholds and audit priority. Policy matching does not set
numeric thresholds, so the attack surface is much smaller.

---

## Meta-Test: Permanent Guardrail

`tests/test_trust_boundary.py::test_no_risk_engines_read_untrusted_payload_fields` reads the
engine source files and asserts that no banned `payload.get("X"` patterns appear for
risk-relevant fields. If this test fails after a code change, the change introduced an
untrusted payload read. Fix by sourcing the field from `ConnectorObservation` instead.

---

## Future Work

1. **Per-field provenance** — `FieldObservation(value, provenance: DERIVED|ASSERTED|INFERRED)` for mixed-trust observations.
2. **`BlastRadiusConfidence` enum** — distinguish "unknown user impact" from "verified zero."
3. **Connector attestation** — cryptographic or signature-based verification that a connector observation was independently derived.
4. **`independently_derived` field** — add to `ConnectorObservation` once a concrete enforcement mechanism exists. Without enforcement, it would be `trust_me_bro=True` with no security value.
5. **HTTP API** — add `observation` to the `/decisions` request body for Phase 1.
6. **`EvaluationContext` expansion** — absorb `observation` into context to reduce per-call noise.
7. **Per-field `facts_source`** — `FactsSource` is currently evaluation-level. Phase 1 may evolve this to per-field provenance (e.g. environment from connector, reversibility from agent).

---

## Phase 0 HTTP Trust Model

### Current state

`/decisions` runs without real connectors. The `derive_connector_observation()` function in
`src/voscus/engine/observation_seam.py` is the seam point — it always returns `None` in Phase 0.

Therefore, all observations are absent. Engines fall back to validated action structural fields:

```text
context.environment    — normalized at schema boundary (aliases and whitespace stripped)
reversibility          — action.reversibility.is_reversible
execution_scope        — action.execution_scope
```

These are low-trust hints — the agent supplies them. They are validated by the schema but not
independently verified by a connector.

**Unknowns never reduce risk.** An unrecognised environment string is normalized to `"unknown"`,
not rejected. `"unknown"` is treated conservatively: it does not grant production status, but
other signals (`execution_scope="production"`, observation) still fire independently.

### `facts_source` provenance field

Every evaluation response and audit event includes a `facts_source` field:

| Value | Meaning | When |
|-------|---------|------|
| `"agent_declared"` | Facts sourced from validated action structural fields | No observation present (Phase 0) |
| `"connector_observed"` | Facts independently verified by a connector | Observation present (Phase 1+) |

`facts_source` appears in:
- `/decisions` HTTP response JSON
- Audit `metadata_json` for `decision_recorded` events

`trust_level` (`"low"` / `"high"`) is **not persisted** — it is derivable from `facts_source`
and storing it would create two fields that can disagree.

### Production detection precedence

```text
1. observation.environment (normalized) → "production"  [connector-authoritative; Phase 1+]
2. action.execution_scope == "production"               [structural field]
3. action.context.environment == "production"           [structural field, normalized at schema]
```

Environment normalization aliases: `"prod"` → `"production"`, `"dev"` → `"development"`,
`"stage"` → `"staging"`, `"testing"` → `"test"`. All paths go through `normalize_environment()`.

### Future connector plans

Phase 1 will wire real connectors by replacing the body of `derive_connector_observation()`
in `observation_seam.py` — the route handler and evaluation pipeline are unchanged. Candidate
connectors: GitHub (code review), cloud (IAM/environment verification), banking (transaction limits).
