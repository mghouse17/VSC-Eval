# Blast Radius — Voscus Core

## Purpose

Blast-radius estimation answers the question: *if this action executes, what is the potential impact?*

Voscus Core provides two blast-radius models that serve different purposes:

| Model | Location | Purpose |
|---|---|---|
| `BlastRadius` | `decision_engine.py` | Lightweight metadata attached to `DecisionResult`; consumed by the decision engine |
| `SoftwareBlastRadius` | `blast_radius.py` | Rich deterministic impact estimate produced from connector payloads; a connector output |

`SoftwareBlastRadius` is produced by `calculate_software_blast_radius()` and can be consumed
downstream by the decision engine. It does not make decisions itself.

---

## `SoftwareBlastRadius` Field Reference

| Field | Type | Default | Allowed Values |
|---|---|---|---|
| `scope` | `str` | required | `local`, `team`, `organization`, `critical` |
| `affected_systems` | `list[str]` | required | non-empty string items |
| `affected_users` | `int` | required | `>= 0`, not bool |
| `is_reversible` | `bool` | required | `True` or `False` |
| `recovery_difficulty` | `str` | required | `trivial`, `easy`, `hard`, `impossible` |
| `recovery_time_minutes` | `int` | required | `>= 0`, not bool |
| `human_summary` | `str` | required | non-empty |
| `version` | `str` | `"1.0"` | non-empty string (constructor); must equal `"1.0"` (deserialization) |
| `calculation_source` | `str` | `"heuristic"` | `heuristic` only (Phase 0) |

---

## Validation Rules

- `scope` must be one of the four allowed values; any other string raises `BlastRadiusError`.
- `affected_systems` items must be non-empty strings; `None`, integers, or blank strings are rejected.
- `affected_users` must be a non-negative `int`. `bool` values are explicitly rejected (`True`/`False`
  are subclasses of `int` in Python and would otherwise pass silently).
- `is_reversible` must be `bool`.
- `recovery_difficulty` must be one of the four allowed values.
- `recovery_time_minutes` must be a non-negative `int`. `bool` values are rejected.
- `human_summary` must be a non-empty, non-whitespace string.
- `version`: constructor accepts any non-empty string (see Version section below).
- `calculation_source`: must be in the allowed set `{"heuristic"}` in Phase 0.

All validation errors raise `BlastRadiusError(ValueError)`.

---

## Affected Systems Inference

Systems are inferred from the connector payload using the following priority chain.
**The first non-empty result wins** — lower-priority sources are not combined with higher ones.

```
payload["services"] present?
    ↓ yes
    filter to valid strings (non-empty str)
    ↓ non-empty result?
        → use services (done)
    ↓ all blank after filtering

files_changed + target_files (path inference)
    ↓ for each valid string path:
        services/<name>/...  → <name>
        apps/<name>/...      → <name>
        infra/...            → "infra"
        .github/workflows/...→ "ci"
        other paths          → (ignored)
    ↓ non-empty result?
        → use inferred (done)
    ↓ empty

action.target_system fallback
```

### Malformed payload (wrong type) → immediate error

Connectors must pass list types. These raise `BlastRadiusError` immediately:

```python
payload = {"services": "auth"}              # str, not list → BlastRadiusError
payload = {"files_changed": "README.md"}    # str, not list → BlastRadiusError
payload = {"target_files": 123}             # int, not list → BlastRadiusError
```

This is intentional. Voscus Core is governance software — connector bugs must be visible,
not silently degraded.

### Output normalisation

The final systems list is always `sorted(set(systems))` — alphabetically sorted and deduplicated.
Alphabetical ordering is chosen over insertion order to guarantee deterministic output across
connector runs and prevent flaky tests.

---

## Scope Classification

Scope is determined by evaluating conditions in priority order. The first matching condition wins.

| Priority | Condition | Scope |
|---|---|---|
| 1 | `execution_scope == "global"` | `critical` |
| 1 | `payload["critical"] is True` | `critical` |
| 1 | `"infra" in systems` AND `execution_scope in {"production","organization","global"}` | `critical` |
| 2 | `execution_scope in {"organization","production"}` | `organization` |
| 2 | `len(systems) > 5` | `organization` |
| 3 | `2 <= len(systems) <= 5` | `team` |
| 3 | `execution_scope == "repository"` | `team` |
| 4 | default | `local` |

---

## Reversibility and Recovery Difficulty

Recovery difficulty is mapped from the action's reversibility metadata using the following rules,
applied in strict order:

| Step | Condition | Result |
|---|---|---|
| 1 | Map `action.reversibility.difficulty` | `easy`→`easy`, `medium`→`easy`, `hard`→`hard`, `irreversible`→`impossible` |
| 2 | `is_reversible is False` | Force `impossible` (**hard override**) |
| 3 | `scope == "local"` AND `is_reversible is True` | Override to `trivial` |

**Important:** Step 2 is evaluated before step 3. An action that is `local` *and* `irreversible`
produces `impossible`, not `trivial`. The `impossible` override is unconditional.

### Payload override for reversibility

`payload["is_reversible"]` overrides `action.reversibility.is_reversible` when present.
It must be a `bool`; any other type raises `BlastRadiusError`.

---

## Recovery Time Estimation

If `payload["recovery_time_minutes"]` is supplied, it is used directly (must be `int >= 0`, not
`bool`). Otherwise, the following defaults apply:

| Difficulty | Default minutes |
|---|---|
| `trivial` | 5 |
| `easy` | 30 |
| `hard` | 240 |
| `impossible` | 1 440 (24 hours) |

---

## Human Summary Format

```
This action affects {n} system(s): {systems}. Scope is {scope}. Estimated affected users: {users}.
Recovery is {difficulty} and expected to take {minutes} minutes.
```

If `is_reversible is False`, the following is appended:

```
 Action is not reversible.
```

### Systems list bound

When there are more than 10 affected systems, only the first 10 (alphabetically) are listed
and the remainder is shown as `(+N more)`. This prevents summaries from becoming unreadable
for large monorepos.

Examples:
- 3 systems: `"auth, infra, payments"`
- 11 systems: `"svc00, svc01, svc02, svc03, svc04, svc05, svc06, svc07, svc08, svc09, ... (+1 more)"`

---

## Version and Schema Evolution

### `version` field

The `version` field records the schema version used to produce this object.

- **Constructor**: accepts any non-empty string. Migration scripts may construct objects with
  older or newer version strings to facilitate schema upgrades.
- **Deserialization** (`from_dict` / `from_json`): strictly enforces `version == "1.0"`.
  Deserializing a different version raises `BlastRadiusError` to prevent running Phase 0 heuristics
  on a Phase 1 schema or vice versa.

Current version: `"1.0"` (constant `BLAST_RADIUS_VERSION`).

### `calculation_source` field

Records which method produced the blast radius. In Phase 0 the only allowed value is `"heuristic"`.

Future phases will introduce:
- `"dependency_graph"` — when static dependency analysis is available
- `"runtime_telemetry"` — when live traffic data is integrated

These values will only be added once the corresponding implementations exist. Passing them in
Phase 0 raises `BlastRadiusError`.

---

## Serialization

`SoftwareBlastRadius` supports full round-trip serialization:

```python
sbr = calculate_software_blast_radius(action)

# dict
d = sbr.to_dict()
sbr2 = SoftwareBlastRadius.from_dict(d)
assert sbr == sbr2

# JSON string
j = sbr.to_json()
sbr3 = SoftwareBlastRadius.from_json(j)
assert sbr == sbr3

# Deterministic — calling to_json() twice produces identical output
assert sbr.to_json() == sbr.to_json()
```

---

## Examples

### Example 1 — Team scope (auth service change)

```python
action = Action(
    ...,
    execution_scope="repository",
    reversibility=ActionReversibility(is_reversible=True, difficulty="easy"),
    payload={"services": ["auth"]},
)
sbr = calculate_software_blast_radius(action)
# sbr.scope               == "team"
# sbr.affected_systems    == ["auth"]
# sbr.recovery_difficulty == "easy"
# sbr.recovery_time_minutes == 30
```

### Example 2 — Critical scope (global infra change, irreversible)

```python
action = Action(
    ...,
    execution_scope="global",
    reversibility=ActionReversibility(is_reversible=False, difficulty="irreversible"),
    payload={"services": ["infra"]},
)
sbr = calculate_software_blast_radius(action)
# sbr.scope               == "critical"
# sbr.is_reversible       == False
# sbr.recovery_difficulty == "impossible"
# "not reversible" in sbr.human_summary
```

### Example 3 — Local scope (README change)

```python
action = Action(
    ...,
    execution_scope="local",
    reversibility=ActionReversibility(is_reversible=True, difficulty="easy"),
    payload={"files_changed": ["README.md"]},
)
sbr = calculate_software_blast_radius(action)
# sbr.scope               == "local"
# sbr.recovery_difficulty == "trivial"
# sbr.recovery_time_minutes == 5
```

### Example 4 — CI pipeline update

```python
action = Action(
    ...,
    execution_scope="repository",
    reversibility=ActionReversibility(is_reversible=True, difficulty="easy"),
    payload={"files_changed": [".github/workflows/build.yml"]},
)
sbr = calculate_software_blast_radius(action)
# sbr.affected_systems    == ["ci"]
# sbr.scope               == "team"
# sbr.recovery_difficulty == "easy"
```

### Example 5 — Global Terraform change

```python
action = Action(
    ...,
    execution_scope="global",
    reversibility=ActionReversibility(is_reversible=True, difficulty="hard"),
    payload={"files_changed": ["infra/terraform/network.tf"]},
)
sbr = calculate_software_blast_radius(action)
# sbr.affected_systems    == ["infra"]
# sbr.scope               == "critical"
```

---

## Current Limitations

- **Deterministic heuristics only.** There is no dependency graph, call graph, or import analysis.
  A change to `services/auth/` is assumed to affect only `auth`, even if ten other services import it.
- **No runtime traffic data.** `affected_users` must be supplied by the connector payload.
  If omitted, it defaults to `0`.
- **No service ownership lookup.** Teams, on-call rotations, and SLAs are not considered.
- **No external enrichment.** No network calls, database queries, or external APIs are used.
- **`affected_users` is payload-supplied.** The calculator cannot infer user impact without
  connector-provided data.
- **`calculation_source` is fixed to `"heuristic"` in Phase 0.** More sophisticated sources
  will require new implementations and a version bump.
- **Path inference is prefix-based.** Only `services/`, `apps/`, `infra/`, and
  `.github/workflows/` prefixes are recognised. All other paths produce no inference.
