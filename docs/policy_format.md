# Policy Format

Voscus policies are YAML files that define deterministic rules for evaluating agent actions. The policy engine matches every normalized `Action` against a loaded `PolicySet` and returns one of four decisions: ALLOW, WARN, ESCALATE, or BLOCK.

No LLM. No network calls. Every output is reproducible given the same action and policy file.

---

## Policy Levels

There are three rule levels, evaluated in descending priority:

| Level | Decision | Meaning |
|---|---|---|
| `hard_blocks` | `BLOCK` | Action is unconditionally rejected. Cannot be overridden. |
| `require_approval` | `ESCALATE` | Action requires human review before execution. |
| `warn` | `WARN` | Action is allowed but generates an audit warning. |

If no rule matches at any level, the decision is `ALLOW`.

**Priority:** `hard_blocks` > `require_approval` > `warn` > ALLOW

The decision is **inferred from the level** the rule lives in — there is no `decision` field inside each rule. A rule in `hard_blocks` always produces BLOCK. A rule in `require_approval` always produces ESCALATE. A rule in `warn` always produces WARN.

If multiple rules at the same level match, all of them are included in the result. Once the strongest matching level is found, lower levels are not evaluated.

---

## YAML Structure

```yaml
schema_version: "1.0"        # Grammar version of this policy format. Required.
policy_version: "2026.05.20"  # Content version of this specific policy. Required.
name: "default-policy"        # Human-readable policy name. Required.
source: "voscus-default"      # Provenance: who/what produced this policy. Required.

hard_blocks:
  - id: "unique-rule-id"
    description: "Optional human-readable description."
    conditions:
      action_type: "permission_grant"
      execution_scope: "global"
    reason: "Reason shown in the evaluation result and audit log."

require_approval:
  - id: "another-unique-id"
    conditions:
      action_type: "config_change"
      execution_scope: "production"
    reason: "Human review required."

warn:
  - id: "warn-rule-id"
    conditions:
      action_type: "data_access"
    reason: "Visible in audit log."
```

### Required top-level fields

| Field | Type | Purpose |
|---|---|---|
| `schema_version` | string | Format version — used to interpret the grammar |
| `policy_version` | string | Content version — used in evaluation results and audit logs |
| `name` | string | Human-readable identifier |
| `source` | string | Provenance — e.g. `"voscus-default"`, `"customer"`, `"emergency"` |

### Optional top-level fields

| Field | Type | Purpose |
|---|---|---|
| `hard_blocks` | list | Zero or more hard-block rules |
| `require_approval` | list | Zero or more approval-required rules |
| `warn` | list | Zero or more warning rules |

Absent level keys and `null`-valued level keys are both treated as empty rule lists.

### Required rule fields

| Field | Required | Type | Purpose |
|---|---|---|---|
| `id` | Yes | string | Unique identifier across all levels in this file |
| `conditions` | Yes | mapping | One or more match conditions (AND-ed) |
| `reason` | Yes | string | Human-readable reason included in evaluation results |
| `description` | No | string | Optional longer description for documentation purposes |

Rule `id` values must be unique across all three levels in a single file.

---

## Supported Condition Fields

### Direct action fields (exact match)

These match top-level `Action` fields by exact value:

| Condition key | Action field |
|---|---|
| `action_type` | `action.action_type` |
| `execution_scope` | `action.execution_scope` |
| `target_system` | `action.target_system` |
| `target_resource` | `action.target_resource` |
| `agent_id` | `action.agent_id` |

### Payload dot-path fields (exact match)

Conditions prefixed with `payload.` traverse into `action.payload` using dot notation:

```yaml
conditions:
  payload.raw_action: "merge_pr"
  payload.metadata.env: "production"
```

This evaluates as:
- `action.payload["raw_action"] == "merge_pr"`
- `action.payload["metadata"]["env"] == "production"`

Missing path segments return no-match (not an error).

**Validation rules for payload paths:**
- Empty segments are rejected at load time: `payload..env` fails
- Paths exceeding `MAX_PAYLOAD_PATH_DEPTH = 10` segments are rejected at load time
- Condition values must not be lists or dicts

### Value comparison (exact match)

Condition values are compared using equality, with a `str()` fallback:
- YAML `true` matches Python `True` and string `"True"`
- YAML integers match via string conversion: `1` matches `"1"`
- All direct action field values are always strings

---

## Regex Conditions

Append `_regex` to a supported condition key to enable regex matching instead of exact equality.

### Supported regex condition keys

| Condition key | Matches against |
|---|---|
| `target_system_regex` | `action.target_system` |
| `target_resource_regex` | `action.target_resource` |
| `agent_id_regex` | `action.agent_id` |
| `payload.<path>_regex` | `action.payload` traversed by `<path>` |

### Blocked regex condition keys

`action_type_regex` and `execution_scope_regex` are **not supported**. These fields use
deterministic enum values — use exact matching instead.

### Payload regex path semantics

`payload.metadata.branch_regex` matches `payload["metadata"]["branch"]` against the regex.
The `_regex` suffix is stripped to determine the traversal path:

```yaml
conditions:
  payload.metadata.branch_regex: "^feature/"
```

Traverses: `action.payload["metadata"]["branch"]` — the `_regex` suffix is NOT part of the path.

### Pattern syntax

```yaml
conditions:
  target_resource_regex: "^repo:infra/[a-z0-9-_]+$"
  agent_id_regex: "^ci-agent-[0-9]+$"
  payload.environment_regex: "^prod(uction)?$"
```

- Patterns use Python `re` syntax
- Matching uses `re.search` (partial match) — **use `^` and `$` anchors for full-string matching**
- Without anchors, `"prod"` matches `"non-prod-backup"` (substring)
- Recommended: always anchor patterns intended for full-string equality

### Regex validation at load time

- Invalid regex patterns fail with `PolicyValidationError` immediately on load
- Patterns longer than `MAX_REGEX_PATTERN_LENGTH = 500` characters are rejected
- Patterns with more than `MAX_REGEX_GROUPS = 20` capturing groups are rejected
- Rules with more than `MAX_REGEX_CONDITIONS_PER_RULE = 10` regex conditions are rejected

### Combining exact and regex conditions

A rule may contain both exact and regex conditions. **All conditions must match** (AND logic):

```yaml
warn:
  - id: "warn-infra-code-write"
    conditions:
      action_type: "code_write"                          # exact match
      target_resource_regex: "^repo:infra/[a-z0-9-]+$"  # regex match
    reason: "Code writes to infra repos require visibility."
```

This rule matches only when both `action_type == "code_write"` AND `target_resource` matches
the regex pattern.

---

## Evaluation Priority

The engine evaluates levels in strict order:

1. `hard_blocks` — if any rule matches, decision is `BLOCK`, evaluation stops
2. `require_approval` — if any rule matches, decision is `ESCALATE`, evaluation stops
3. `warn` — if any rule matches, decision is `WARN`, evaluation stops
4. Default — decision is `ALLOW`

Within a matched level, all matching rules are collected and sorted by `id` for deterministic output.

---

## Example Evaluation Result

Given an action with `action_type=permission_grant, execution_scope=global` evaluated against the default policy:

```json
{
  "decision": "BLOCK",
  "matched_policy_ids": ["block-global-permission-grant"],
  "reasons": ["Global permission grants create an unacceptable blast radius and must be stopped at the engine."],
  "level": "hard_blocks",
  "policy_name": "default-policy",
  "policy_version": "2026.05.19",
  "matched_count": 1
}
```

An action with no matching rules:

```json
{
  "decision": "ALLOW",
  "matched_policy_ids": [],
  "reasons": [],
  "level": null,
  "policy_name": "default-policy",
  "policy_version": "2026.05.19",
  "matched_count": 0
}
```

---

## Bounds

| Bound | Value | Purpose |
|---|---|---|
| `MAX_PAYLOAD_PATH_DEPTH` | 10 | Maximum dot-path segments for payload conditions |
| `MAX_RULES_PER_LEVEL` | 1000 | Maximum rules per policy level |
| `MAX_REGEX_PATTERN_LENGTH` | 500 | Maximum regex pattern length in characters |
| `MAX_REGEX_GROUPS` | 20 | Maximum capturing groups in a single regex pattern |
| `MAX_REGEX_CONDITIONS_PER_RULE` | 10 | Maximum regex conditions in a single rule |

---

## Current Limitations

- **No boolean logic** — conditions within a rule are AND-ed; no OR, NOT, or nested grouping
- **No regex for `action_type` or `execution_scope`** — exact matching only for enum fields
- **Regex matching is `re.search`** — use anchors (`^`, `$`) for full-string matching
- **Regex DoS not defended** — patterns are validated for syntax, length, and group count only.
  Complex backtracking patterns are accepted. Future mitigation: RE2 or timeout-capable engine.
- **Payload depth capped at 10** — paths exceeding this are rejected at parse time

---

## Future Extension Points

- **Boolean logic** — AND/OR nesting in conditions for complex rule expressions
- **`match_mode: fullmatch`** — strict full-string matching without requiring anchors
- **Regex for `action_type` or `execution_scope`** — currently blocked by design
- **Rule inheritance** — base policies that customer policies extend or override
- **Schema versioning enforcement** — reject files whose `schema_version` the engine cannot parse
- **Policy composition** — merge multiple `PolicySet` objects with explicit priority ordering
- **Audit integration** — direct hook from `PolicyEvaluationResult` to a structured audit log sink
- **RE2 or timeout-capable regex** — defence against catastrophic backtracking
