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
schema_version: "0.2.0"       # Grammar version of this policy format. Required.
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

---

## Version Concepts

Three distinct version strings appear in Voscus:

| Field | Where | Meaning |
|---|---|---|
| `schema_version` | Policy YAML top-level | Policy file grammar version. Currently `"0.2.0"`. The engine rejects any other value. |
| `policy_version` | Policy YAML top-level | Operator-defined policy bundle version. Free-form string (e.g. `"2026.07.06"`). Stored in the `decisions` table for auditability. |
| `audit_schema_version` | `metadata_json` inside audit log entries | Audit log entry metadata format version. Currently `"1.0"`. Consumers should check this before parsing shape-sensitive fields. |

---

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

#### Trusted-observer `payload.observed.*` fields

The guarded connectors' [trusted content observers](trusted-observers.md) derive
high-signal facts from the **actual proposed content** (staged Git diff, write bytes,
parsed argv) and project them into `payload.observed.*` with
`facts_source = connector_observed`. These are trusted (agent metadata in
`payload.requested` cannot override them). Policy authors match them like any other
payload dot-path field:

| Observed field | Set for | Representative shipped rule → decision |
|---|---|---|
| `payload.observed.secret_detected` | git, filesystem | `git-block-secret-in-diff`, `fs-block-secret-in-write` → **BLOCK** |
| `payload.observed.sensitive_path_touched` | git | `git-approval-sensitive-path` → **ESCALATE** |
| `payload.observed.scan_truncated` | git | `git-approval-scan-truncated` → **ESCALATE** |
| `payload.observed.large_deletion` | git | `git-warn-large-deletion` → **WARN** |

Git mutations submitted through the generic shell are structurally denied before
policy evaluation. Typed guarded Git commit/push requests continue to expose their
own observed history-rewrite and force-push facts to `git.yaml`.

See [trusted-observers.md](trusted-observers.md) for the complete field list,
`source_kind` emission rules, and configuration.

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

## Specialized Condition Operators

Specialized condition operators match structured properties of an action that cannot be expressed as a simple field equality or regex. Like all conditions within a rule, specialized operators participate in AND logic — all conditions in a rule must match.

Specialized operators are validated at load time and produce `PolicyValidationError` on malformed input. Missing or incompatible payload fields produce a graceful **no-match** at evaluation time — they are never an error at evaluation time.

### `payload_contains_regex`

Recursively scans every string inside `action.payload` — both dictionary **keys and values** — for a regex match. Useful for detecting credentials, secret tokens, or sensitive patterns anywhere in the payload, including tokens hidden as object keys.

```yaml
hard_blocks:
  - id: "block-credential-in-payload"
    conditions:
      payload_contains_regex: "(AKIA[0-9A-Z]{16}|SECRET_KEY|DB_PASSWORD)"
    reason: "Credential detected in payload."
```

**Traversal behaviour:**
- Scans dicts (all keys **and** values), lists (all items), and strings
- Skips `int`, `float`, `bool`, and `None` — only string values are matched (dict keys are strings and are scanned)
- Matching uses `re.search` (partial match); use `^` and `$` anchors for full-string matching

**Depth limit:** Traversal stops at `MAX_PAYLOAD_PATH_DEPTH = 10` nesting levels from the root payload. Consistent with the depth limit on payload dot-path conditions.

**Node limit:** Traversal stops after visiting `MAX_PAYLOAD_SCAN_NODES = 10,000` nodes. When exceeded, the condition is treated as **matched** (fail closed) — see [Truncation behavior](#truncation-behavior--fail-closed) below.

**Scan order:** Traversal follows Python dict iteration order (insertion order, Python 3.7+) and list index order. Values appearing earlier in the payload are scanned first.

### Truncation behavior — fail closed

`payload_contains_regex` is primarily used in hard-block security rules. Failing closed prevents
attackers from constructing intentionally large or deeply-nested payloads that evade inspection by
exceeding traversal limits.

If scanning reaches `MAX_PAYLOAD_SCAN_NODES` (10,000 nodes visited), `MAX_PAYLOAD_PATH_DEPTH`
(10 nesting levels), or `MAX_PAYLOAD_SCAN_STRING_LENGTH` (10,000 characters per string), the
scan stops and the condition is treated as **matched**. The decision result and audit log will
contain:

| `payload_scan_stop_reason` | Meaning |
|---|---|
| `"node_limit"` | Scan stopped: too many nodes visited |
| `"depth_limit"` | Scan stopped: nesting exceeded depth limit |
| `"string_length"` | Scan stopped: string value exceeded per-string length cap |
| `null` | Scan completed without truncation (includes actual matches and no matches) |

A block with a non-null `payload_scan_stop_reason` does not mean the regex was found; it means
scanning was truncated and the rule matched conservatively. Operators can distinguish this from
an actual regex match by checking `payload_scan_stop_reason` in the decision response JSON and
audit log `metadata_json`.

**Future work:** per-rule `on_truncation: fail_closed | fail_open | error` override (not yet
implemented; C.3 always uses `fail_closed`).

**Validation bounds:** Same as regex conditions — non-empty string, length ≤ `MAX_REGEX_PATTERN_LENGTH`, groups ≤ `MAX_REGEX_GROUPS`, valid Python `re` syntax.

`payload_contains_regex` does **not** count toward `MAX_REGEX_CONDITIONS_PER_RULE`. A rule with 10 `_regex` conditions plus one `payload_contains_regex` is valid.

---

### `row_count`

Numeric threshold comparison against `action.payload["row_count"]`. Useful for gating bulk operations above a risk threshold.

```yaml
require_approval:
  - id: "approval-large-data-mutate"
    conditions:
      action_type: "data_mutate"
      row_count:
        gt: 10000
    reason: "Bulk mutations exceeding 10,000 rows require human sign-off."
```

**Supported operators:**

| Operator | Comparison |
|---|---|
| `gt` | `payload["row_count"] > threshold` |
| `gte` | `payload["row_count"] >= threshold` |
| `lt` | `payload["row_count"] < threshold` |
| `lte` | `payload["row_count"] <= threshold` |
| `eq` | `payload["row_count"] == threshold` |

**Condition format:** A mapping with exactly one operator key and a numeric threshold value.

**Graceful non-match:**
- Missing `payload["row_count"]` → no-match (not an error)
- Non-numeric `payload["row_count"]` (e.g., a string) → no-match
- Boolean `payload["row_count"]` → no-match (booleans are not treated as `0` or `1`)

**Load-time errors:**
- Unknown operator → `PolicyValidationError`
- Non-mapping condition value → `PolicyValidationError`
- Multiple operator keys → `PolicyValidationError`
- Boolean or non-numeric threshold value → `PolicyValidationError`

---

### `pii_columns`

Detects PII-sensitive column names in `action.payload["columns"]`. Useful for auditing data queries that touch personal data fields.

```yaml
warn:
  - id: "warn-pii-column-access"
    conditions:
      action_type: "data_access"
      pii_columns:
        contains_any:
          - email
          - ssn
          - phone_number
          - date_of_birth
    reason: "Queries against PII columns must appear in the audit log."

  - id: "warn-full-pii-export"
    conditions:
      action_type: "data_access"
      pii_columns:
        contains_all:
          - email
          - ssn
    reason: "Combined email and SSN access suggests a full identity export."
```

**Supported modes:**

| Mode | Matches when |
|---|---|
| `contains_any` | At least one column in the payload matches any target column name |
| `contains_all` | Every target column name is present in the payload columns |

**Case-insensitive:** Column names are compared case-insensitively. `EMAIL`, `Email`, and `email` all match the target `email`.

**Graceful non-match:**
- Missing `payload["columns"]` → no-match (not an error)
- `payload["columns"]` is not a list → no-match
- Non-string items in `payload["columns"]` are silently skipped; string items are still checked

**Load-time errors:**
- Unknown mode key → `PolicyValidationError`
- Non-mapping condition value → `PolicyValidationError`
- Multiple mode keys → `PolicyValidationError`
- Empty target list → `PolicyValidationError`
- Non-string items in the target list → `PolicyValidationError`

**Name-based only:** `pii_columns` matches by column name only. There is no schema introspection, no data classification, and no regex matching on column names. Presence of the column name in `payload["columns"]` is the only signal.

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
  "matched_rules": ["block-global-permission-grant"],
  "reasons": ["Global permission grants create an unacceptable blast radius and must be stopped at the engine."],
  "level": "hard_blocks",
  "policy_name": "default-policy",
  "policy_version": "2026.05.19",
  "matched_count": 1,
  "evaluated_at": "2026-06-09T12:00:00+00:00",
  "payload_scan_stop_reason": null
}
```

An action with no matching rules:

```json
{
  "decision": "ALLOW",
  "matched_rules": [],
  "reasons": [],
  "level": null,
  "policy_name": "default-policy",
  "policy_version": "2026.05.19",
  "matched_count": 0,
  "evaluated_at": "2026-06-09T12:00:00+00:00",
  "payload_scan_stop_reason": null
}
```

**Field notes:**
- `matched_rules` — list of rule IDs that matched at the winning level (empty for ALLOW)
- `evaluated_at` — ISO-8601 UTC timestamp of when `evaluate_policy()` was called
- `payload_scan_stop_reason` — `null` when scan completed normally; `"node_limit"` or `"depth_limit"` when truncated (see [Truncation behavior](#truncation-behavior--fail-closed))

> **`level` is an internal classification** that maps to YAML policy section names (`require_approval`, `hard_blocks`, `warn`). It is not part of the public decision vocabulary. A response where `"decision": "ESCALATE"` and `"level": "require_approval"` appear together is correct — they refer to different namespaces. The public decision enum uses `ESCALATE`; the YAML section key (and this internal field) uses `require_approval`.

---

## Bounds

| Bound | Value | Purpose |
|---|---|---|
| `MAX_PAYLOAD_PATH_DEPTH` | 10 | Maximum dot-path segments for payload conditions; also bounds `payload_contains_regex` traversal depth |
| `MAX_RULES_PER_LEVEL` | 1000 | Maximum rules per policy level |
| `MAX_REGEX_PATTERN_LENGTH` | 500 | Maximum regex pattern length in characters |
| `MAX_REGEX_GROUPS` | 20 | Maximum capturing groups in a single regex pattern |
| `MAX_REGEX_CONDITIONS_PER_RULE` | 10 | Maximum regex conditions in a single rule (`payload_contains_regex` does not count toward this limit) |
| `MAX_PAYLOAD_SCAN_NODES` | 10,000 | Maximum nodes visited per `payload_contains_regex` recursive scan |
| `MAX_PAYLOAD_SCAN_STRING_LENGTH` | 10,000 | Maximum characters per string value scanned by `payload_contains_regex`; strings exceeding this are treated as matched (fail closed) and set `payload_scan_stop_reason` to `"string_length"` |

---

## Current Limitations

- **No boolean logic** — conditions within a rule are AND-ed; no OR, NOT, or nested grouping
- **No regex for `action_type` or `execution_scope`** — exact matching only for enum fields
- **Regex matching is `re.search`** — use anchors (`^`, `$`) for full-string matching
- **Regex DoS (Phase 0 static bounds only)** — Nested quantifier patterns (e.g. `(a+)+`) are
  rejected at policy load time by `_check_regex_safety`. Runtime payload scans are bounded by
  node limit, depth limit, and per-string length cap — all fail closed. Full runtime protection
  (RE2 or timeout-capable engine) is Phase 1; alternation-based patterns (e.g. `(a|aa)+`) are
  not yet caught.
- **Payload depth capped at 10** — paths exceeding this are rejected at parse time
- **`pii_columns` matches by column name only** — name-based detection only; no schema introspection, data classification, or regex matching on column names. A column named `email_backup` does not match the target `email`.

---

## Future Extension Points

- **Boolean logic** — AND/OR nesting in conditions for complex rule expressions
- **`match_mode: fullmatch`** — strict full-string matching without requiring anchors
- **Regex for `action_type` or `execution_scope`** — currently blocked by design
- **Rule inheritance** — base policies that customer policies extend or override
- **Schema versioning enforcement** — reject files whose `schema_version` the engine cannot parse
- **Policy composition** — merge multiple `PolicySet` objects with explicit priority ordering
- **Audit integration** — direct hook from `PolicyEvaluationResult` to a structured audit log sink
- **RE2 or timeout-capable regex** — runtime guard against catastrophic backtracking for patterns
  that pass the static nested-quantifier check (e.g. `(a|aa)+`); Phase 0 static checks are a
  necessary but insufficient defence
- **PII column aliases** — e.g., `email` → `{email, email_address, user_email}`, `phone_number` → `{phone, mobile}` — so aliases are automatically covered without enumerating every variant in each rule
- **Configurable node limit** — `MAX_PAYLOAD_SCAN_NODES` is currently a global constant; a future per-rule override would allow high-trust rules to scan larger payloads without relaxing the global bound
