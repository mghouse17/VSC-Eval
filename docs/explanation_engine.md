# Explanation Engine — Voscus Core

## 1. Purpose and v1 Constraints

The Explanation Engine translates a `DecisionResult` and its inputs into a structured,
human-readable `Explanation`. It answers *why* a decision was reached in language an operator
or AI agent can act on.

**v1 non-goals:** no LLMs, no ML models, no external APIs, no database calls, no network access.

---

## 2. Determinism Invariant

> **Explanation Engine v1 is deterministic. The same inputs MUST always produce identical
> explanations. No randomness, external services, network calls, or LLMs may participate
> in explanation generation.**

This invariant exists because governance decisions are audit-logged and replayed. An explanation
that can vary across runs would make audits unreliable and prevent snapshot-based regression testing.

Any future version that relaxes this invariant (e.g., LLM-generated summaries) must be in a
new module, must set `source="llm"`, and must never be activated by `build_explanation` with
`source="template"`.

---

## 3. `TriggeredRule` Field Reference

Represents a policy rule that matched and influenced the decision.

| Field | Type | Required | Notes |
|---|---|---|---|
| `id` | `str` | yes | Non-empty; unique rule identifier |
| `name` | `str \| None` | no | Coerced to `id` when `None`; forward-compatible with Phase 1 named policies |
| `severity` | `str` | yes | One of: `info`, `low`, `medium`, `high`, `critical` |

**`name: str | None` coercion:** When `name=None`, `__post_init__` coerces it to `id` so that all
downstream display code always has a non-empty string. Phase 1 policies may carry human-readable
names (`"Secrets Exposure"`); accepting `None` now avoids a breaking constructor change.

---

## 4. `Explanation` Field Reference

| Field | Type | Default | Notes |
|---|---|---|---|
| `triggered_rule` | `TriggeredRule \| None` | required | `None` for ALLOW or risk-only decisions |
| `relevance` | `str` | required | Non-empty; describes why the rule or risk triggered |
| `blast_radius_summary` | `str` | required | Non-empty; human-readable impact estimate |
| `recommended_action` | `str` | required | Non-empty; what the caller should do |
| `narrative` | `str` | required | Non-empty; full explanation sentence |
| `version` | `str` | `"1.0"` | See version policy below |
| `source` | `str` | `"template"` | See source policy below |

---

## 5. Narrative Template

The narrative uses a fixed four-clause template:

```
Agent is {verb_phrase} {object}.
This action {consequence}.
Decision: {decision_label}.
Therefore: {recommendation}
```

**Why `Decision: {label}` is included:** Humans scanning governance logs identify the decision
outcome much faster from the explicit label (`BLOCK`, `WARN`, `ALLOW`) than from reading
consequence prose alone. Including it makes the explanation self-contained in isolated log views.

### Verb phrase table

| `action_type` | Verb phrase |
|---|---|
| `code_write` | `modifying` |
| `config_change` | `changing` |
| `data_access` | `accessing` |
| `data_mutate` | `modifying` |
| `permission_grant` | `granting access to` |
| `governance_decision` | `deciding on` |
| (unknown) | `performing action on` |

Verb phrases are stored as pre-conjugated gerund phrases to avoid the broken `{verb}ing` expansion
for multi-word verbs (e.g., `"grant access to"` + `"ing"` → `"grant access toing"`).

---

## 6. Consequence Mapping

| `FinalDecision` | Consequence text |
|---|---|
| `BLOCK` | `creates unacceptable risk` |
| `REQUIRE_APPROVAL` | `requires human approval` |
| `WARN` | `may require attention` |
| `ALLOW` | `is within current policy and risk bounds` |

---

## 7. Recommended Action Mapping

| `FinalDecision` | Recommended action |
|---|---|
| `BLOCK` | `Do not proceed until the policy violation is resolved.` |
| `REQUIRE_APPROVAL` | `Submit this action for human review before proceeding.` |
| `WARN` | `Proceed carefully and review the warning context.` |
| `ALLOW` | `Proceed with the action.` |

---

## 8. `MAX_RESOURCE_LENGTH` Truncation

`target_resource` in the narrative is truncated to `MAX_RESOURCE_LENGTH = 100` characters to prevent
explanation strings from becoming unwieldy when resources carry long URIs or paths.

When truncated, the last characters of the 100-char prefix are right-stripped and `"..."` is appended.

If `target_resource.strip()` is empty (blank or whitespace-only), the narrative uses
`"the target resource"` as a placeholder.

---

## 9. Blast-Radius Summary — Two Paths

`build_explanation` accepts a `blast_radius` parameter that may be either `SoftwareBlastRadius`
or `BlastRadius`. The path taken depends on whether the object has a `human_summary` attribute:

**Path 1 — `SoftwareBlastRadius`** (has `human_summary`):
The pre-built summary is used verbatim.

**Path 2 — `BlastRadius`** (no `human_summary`):
A summary is built from `to_dict()` fields:
```
Scope is {scope}. Affected systems: {systems}. Estimated affected users: {users}.
```
If `estimated_users_affected` is `None`, the text shows `"unknown"`.

The `blast_radius` parameter is separate from `decision_result.blast_radius` because
`DecisionResult.blast_radius` is typed as `BlastRadius`. Callers who ran
`calculate_software_blast_radius()` have a `SoftwareBlastRadius` — passing it separately
avoids a type mismatch.

---

## 10. Triggered Rule Fallback

When `triggered_rule=None` is passed to `build_explanation`, the engine attempts to build one
from `decision_result.triggered_rules`:

- If `triggered_rules` is non-empty, `triggered_rules[0]` is used as the rule `id`.
  Severity is inferred from the `FinalDecision` using the fallback severity map (see §11 below).
- If `triggered_rules` is empty, `triggered_rule` remains `None` in the output.
  This is the normal case for `ALLOW` decisions and risk-only `WARN` decisions.

---

## 11. Relevance Text

The `relevance` field explains why the rule or risk triggered.

**When a rule is present:**
```
Rule {id} ({severity}) matched the action and influenced the decision.
```
Severity is included because it is the most scannable piece of context after the decision label.

**When no rule triggered:**
```
No policy rule directly triggered. The explanation is derived from risk assessment and blast-radius context.
```
This is the standard text for `ALLOW` decisions and for risk-threshold-triggered `WARN` decisions
where no policy rule matched.

### Fallback severity map (for auto-constructed rules)

| `FinalDecision` | Fallback severity |
|---|---|
| `BLOCK` | `critical` |
| `REQUIRE_APPROVAL` | `high` |
| `WARN` | `medium` |
| `ALLOW` | `info` |

---

## 12. Version — Constructor Flexible, Deserialization Strict

- **Constructor**: accepts any non-empty string for `version`. Migration scripts may need to
  construct `Explanation` objects for multiple schema versions simultaneously.
- **`from_dict` / `from_json`**: if the `"version"` key is present and its value differs from
  `EXPLANATION_VERSION`, an `ExplanationError` is raised. Deserializing an incompatible schema
  must fail explicitly.

Current version: `"1.0"` (constant `EXPLANATION_VERSION`).

---

## 13. Source — Constructor Strict

- **Constructor**: must be one of `_ALLOWED_SOURCES = {"template"}` in Phase 0. Passing an
  unsupported source (`"llm"`, `"hybrid"`) raises `ExplanationError`.
- **`from_dict`**: `source` is optional on the wire; defaults to `"template"` when absent.

Evolution path:
- `"llm"` — when an LLM-generated summary path is implemented in a future version.
- `"hybrid"` — when a template + LLM fallback path is implemented.

These values will only be added when the corresponding implementations exist.

---

## 14. Serialization Round-Trip

`Explanation` and `TriggeredRule` both support full round-trip serialization.

```python
exp = build_explanation(action, decision_result, blast_radius)

# dict round-trip
d = exp.to_dict()
exp2 = Explanation.from_dict(d)
assert exp == exp2

# JSON round-trip
j = exp.to_json()
exp3 = Explanation.from_json(j)
assert exp == exp3
```

Serialization is deterministic: `to_json()` called twice on the same object produces identical
output because `json.dumps` on a dict with stable keys is deterministic.

---

## 15. `build_explanation` Parameter Contract

```python
def build_explanation(
    action: Action,
    decision_result: DecisionResult,
    blast_radius: SoftwareBlastRadius | BlastRadius,
    triggered_rule: TriggeredRule | None = None,
) -> Explanation:
```

| Parameter | Type | Notes |
|---|---|---|
| `action` | `Action` | Required; provides `action_type` and `target_resource` |
| `decision_result` | `DecisionResult` | Required; provides `decision`, `triggered_rules` |
| `blast_radius` | `SoftwareBlastRadius \| BlastRadius` | Required; provides impact summary |
| `triggered_rule` | `TriggeredRule \| None` | Optional; if `None`, fallback is attempted from `decision_result.triggered_rules` |

Passing a wrong type for any required parameter raises `ExplanationError`.

---

## 16. Current Limitations

- **No LLM summaries.** All text is produced by fixed templates. Nuanced explanations
  (e.g., "this rule is triggered because your org policy prohibits writes to production secrets")
  require v2 with an LLM path.
- **Severity is inferred from `FinalDecision`** when no caller-supplied rule is present.
  This is coarse — two different rules with different severities that both produce a BLOCK
  will both show `critical`.
- **No multi-rule explanations.** Only the first triggered rule is referenced.
  If three rules triggered, only one appears in the explanation.
- **`blast_radius` is not validated semantically.** The engine accepts any
  `SoftwareBlastRadius` or `BlastRadius` instance; it does not cross-check whether the blast
  radius matches the action.
- **`source` locked to `"template"` in Phase 0.** More sophisticated generation methods
  require explicit Phase 1 work and a new allowed source value.
