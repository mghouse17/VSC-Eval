# Voscus Phase 1 — Canonical Domain Model

Status: **frozen** (schema_version `1.0`). This document is the single
authoritative reference for the seven core Voscus governance objects:
**Project, Session, Run, Action, Decision, Approval, Execution**.

Implementation lives in `src/voscus/domain_model/`. JSON Schemas live in
`schemas/v1/`. Persistence is added via migrations `006`–`008` in
`src/voscus/db/migrations/`, with insert/load primitives in
`src/voscus/db/domain_store.py`.

For **runtime behavior** — run concurrency, ownership across surfaces,
sources of truth, and which status values Phase 2 actually produces — see
`docs/phase2-scope.md`, which takes precedence over this document where the
two disagree. This document remains authoritative for the frozen
`schema_version 1.0` field definitions themselves.

This package is strictly **additive** on top of the Phase 0 deterministic
engine (`voscus.engine`) and its persistence layer (`voscus.db`). Phase 0's
`Action`, decision/risk/blast-radius/policy engines, database schema, API
routes, and CLI are unchanged. See "Compatibility Policy" below.

---

## 1. Scope boundary

This is a data-modeling deliverable. It defines, validates, persists, and
documents the seven canonical objects. It deliberately does **not** add:

- new Flask routes or CLI commands,
- an approval-review UI or workflow engine,
- an execution dispatcher/orchestrator,
- an Organization object (no demonstrated need — see §3.1),
- event sourcing (Phase 0's SQLite + audit log architecture is retained as-is).

Those are Phase 1.x+ product features that will consume this schema once it
is frozen.

---

## 2. Schema-freeze policy

- Every canonical object carries `schema_version`. The current, only
  supported value is **`"1.0"`** (`voscus.domain_model.common.
  CURRENT_SCHEMA_VERSION` / `SUPPORTED_SCHEMA_VERSIONS`).
- **`"1.0"` becomes fully frozen only after the execution state machine and its
  Phase 1 API/SDK contract are approved and merged.** The **Execution** record
  was an unreleased draft (no persisted rows, no writer, no consumer) and was
  finalized *in place* during the execution-state-machine task — migration 008,
  the runtime model, JSON Schema, docs, and tests were revised directly rather
  than issuing a `2.0` migration for a schema that had never been used (runtime
  databases are generated locally and never committed, so no deployed database
  pinned the draft). The other six objects (Project, Session, Run, Action,
  Decision, Approval) have been stable since their introduction. Once the API/SDK
  ships, the rules below apply without exception to all seven objects.
- After that point, **no field may be renamed, removed, retyped, or have its
  meaning changed** without bumping `schema_version` and shipping:
  1. an updated JSON Schema under a new `schemas/v2/` directory,
  2. a database migration (new nullable columns/tables — never destructive
     in place),
  3. an explicit compatibility adapter if old and new records must coexist,
  4. updated tests (including new schema-drift and backward-compatibility
     cases), and
  5. an update to this document's field tables and the "Migration Guide"
     section below.
- **Additive, backward-compatible changes** (a new *optional* field with a
  safe default, a new enum member that does not change existing behavior,
  a new index) may be made within `1.x` without a major version bump, but
  must still update this document, the JSON Schema, and the schema-drift
  tests in the same change.
- Nothing under `schema_version: "1.0"` is ever silently reinterpreted.
  Unknown values (an enum member this codebase doesn't recognize, an
  unexpected `schema_version`) are rejected at construction (`from_dict`),
  never coerced.

### Migration guide for a future schema version

1. Add the new field(s)/enum member(s) to the relevant dataclass in
   `voscus/domain_model/`, defaulted so `schema_version: "1.0"` records
   remain constructible without them.
2. Add `"1.1"` (or `"2.0"` for a breaking change) to
   `SUPPORTED_SCHEMA_VERSIONS` in `common.py`; do not remove `"1.0"` until
   every persisted `1.0` record has been migrated or the deprecation window
   documented here has elapsed.
3. Add `schemas/v1_1/` (or `v2/`) JSON Schemas — copy, don't mutate, the
   prior version's files, so old integrations can keep validating against
   the version they were built for.
4. Write a new, additive SQL migration (next `NNN_*.sql` file). Never edit a
   shipped migration file.
5. If field *meaning* changed (not just an addition), write an explicit
   adapter function (`from_v1_0_dict` style, mirroring
   `Action.from_engine_action`) and a round-trip test proving no information
   is silently dropped or reinterpreted.
6. Update this document's field tables, the ER diagram if relationships
   changed, and the version note at the top of this file.
7. Run the full test suite, including `tests/domain_model/test_schema_drift.py`.

---

## 3. Identifier & timestamp conventions

- **Identifiers**: every new Phase 1 object id is a **UUIDv7** string,
  generated by `voscus.domain_model.common.new_id()` (`uuid.uuid7()` —
  natively supported by this stack's Python 3.14). UUIDv7 is time-ordered,
  which keeps new rows index-friendly. IDs are always the canonical public
  identifier; no database row number is ever exposed.
  - Deviation note: the frozen Phase 0 engine `Action.id`
    (`voscus.engine.action_schema.Action`) remains **UUIDv4**
    (`uuid.uuid4()`), unchanged, because that module is not rewritten. The
    canonical `Action.action_id` (UUIDv7) is passed through unchanged as the
    engine `Action.id` on conversion — the engine accepts any UUID version.
  - Field names: `project_id`, `session_id`, `run_id`, `action_id`,
    `decision_id`, `approval_id`, `execution_id` — used consistently as both
    the object's own primary identifier and as the foreign-key field name
    wherever another object references it.
- **Timestamps**: every timestamp field is UTC, timezone-aware, and
  serializes as ISO 8601 (`datetime.isoformat()`). Naive datetimes passed at
  construction are stamped UTC, never silently reinterpreted as local time.
  Field names follow the required vocabulary: `created_at`, `updated_at`,
  `started_at`, `completed_at`, `expires_at`, `evaluated_at` (Decision's
  "decided_at" equivalent — see §9.5), `requested_at` (Action/Approval).
  No field is named `time`, `date`, or `timestamp`.

---

## 4. Centralized enums

Single source of truth: `voscus.domain_model.enums`. Re-exported (not
redefined) from `voscus.engine.types` where Phase 0 already owns the
vocabulary; new enums are defined here.

| Enum | Values | Origin |
|---|---|---|
| `ActionType` | `code_write`, `config_change`, `data_access`, `data_mutate`, `permission_grant`, `governance_decision` | re-exported from `voscus.engine.types` |
| `ExecutionScope` | `local`, `repository`, `tenant`, `production`, `organization`, `global` | re-exported from `voscus.engine.types` |
| `ReversibilityDifficulty` | `easy`, `medium`, `hard`, `irreversible` | re-exported from `voscus.engine.types` |
| `DecisionOutcome` | `ALLOW`, `WARN`, `ESCALATE`, `BLOCK` | re-exported as `FinalDecision` from `voscus.engine.types` — see §10 |
| `ActorType` | `agent`, `human`, `system`, `admin` | new; identical vocabulary to `audit_log.actor_type` |
| `ActionOrigin` | `agent`, `operator`, `policy_system`, `recovery_system`, `connector`, `external_api` | new; **origin category** of an Action, orthogonal to `ActorType` — see §7 disambiguation |
| `ProjectStatus` | `active`, `archived` | new |
| `SessionStatus` | `pending`, `active`, `completed`, `failed`, `cancelled`, `expired` | new; widened from the original `active`/`ended`/`expired` by migration 027 |
| `RunStatus` | `pending`, `running`, `succeeded`, `failed`, `cancelled`, `timed_out` | new |
| `ApprovalStatus` | `pending`, `approved`, `rejected`, `expired`, `cancelled` | new; extends Phase 0's `escalations.status` (+`expired`) |
| `ExecutionStatus` | `pending`, `authorized`, `executing`, `succeeded`, `failed`, `cancelled`, `timed_out`, `unknown` | new; the execution state machine — see docs/execution-state-machine.md |
| `AuthorizationDisposition` | `ALLOW`, `ESCALATE`, `DENY` | new; the 3-valued execution disposition derived from the engine's 4-valued outcome (ALLOW/WARN→ALLOW, ESCALATE→ESCALATE, BLOCK→DENY) |

`context.environment` (Action) is a deliberate exception — see §7's
"Action: Engine Compatibility" for why it stays an open, non-empty string
rather than a closed enum.

---

## 5. Entity-relationship diagram

```mermaid
erDiagram
    PROJECT ||--o{ SESSION : "has many"
    SESSION ||--o{ RUN : "has many"
    RUN ||--o{ ACTION : "has one or more"
    ACTION ||--o{ DECISION : "may be (re)evaluated into many, immutable"
    DECISION ||--o{ APPROVAL : "zero or more (single-reviewer today)"
    ACTION ||--o{ EXECUTION : "zero or more attempts"
    DECISION ||--o{ EXECUTION : "authorizes"
    APPROVAL ||--o{ EXECUTION : "authorizes when ESCALATE"

    PROJECT {
        string project_id PK
        string schema_version
        string name
        string status
    }
    SESSION {
        string session_id PK
        string project_id FK
        string status
    }
    RUN {
        string run_id PK
        string project_id FK
        string session_id FK
        string status
        string parent_run_id FK
        string retry_of_run_id FK
    }
    ACTION {
        string action_id PK
        string project_id FK
        string session_id FK
        string run_id FK
        string action_type
        string execution_scope
    }
    DECISION {
        string decision_id PK
        string action_id FK
        string outcome
        float risk_score
    }
    APPROVAL {
        string approval_id PK
        string decision_id FK
        string action_id FK
        string status
    }
    EXECUTION {
        string execution_id PK
        string action_id FK
        string decision_id FK
        string approval_id FK
        string status
    }
```

---

## 6. Relationships and cardinality

| Relationship | Cardinality | Enforced by |
|---|---|---|
| Project → Session | one project has many sessions | `sessions.project_id` FK (DB); `validate_session_in_project` (app) |
| Session → Project | each session belongs to exactly one project | `Session.project_id` required field |
| Session → Run | one session has many runs | `runs.session_id` FK (DB); `validate_run_in_session` (app) |
| Run → Session/Project | each run belongs to exactly one session and (transitively) one project | `Run.project_id`/`session_id` required; `validate_run_in_session` checks both agree |
| Run → Action | one run has one or more actions | `actions.run_id` FK (DB, nullable — Phase 0 actions predate this); `validate_action_in_run` (app) |
| Action → Run/Session/Project | each action belongs to exactly one run (when attached) | `Action.run_id`/`session_id`/`project_id` |
| Action → Decision | **one or more** — every (re)evaluation creates a new immutable Decision; the Action is never re-scored in place | `decisions.action_id` FK; no uniqueness constraint |
| Decision → Approval | **zero or more** — schema permits multiple (future quorum/multi-reviewer); Phase 0/1 application logic creates at most one per ESCALATE Decision | `escalations.decision_id` FK; `validate_approval_matches_decision` |
| Action → Execution | **zero or more** — an Action may never be executed (e.g. BLOCK), or may be attempted multiple times (retry) | `executions.action_id` FK |
| Execution → Decision | **required** — every Execution references the Decision that authorized it | `executions.decision_id` NOT NULL FK |
| Execution → Approval | **required when the Decision is ESCALATE** | `executions.approval_id` nullable FK; enforced at the application layer by `authorize_execution` (a DB CHECK cannot express this cross-table conditional in SQLite) |
| Action → Action (`PARENT_OF`) | **zero or one parent, many children** — the sole authoritative representation of Action parentage; there is deliberately no `actions.parent_action_id` | `action_relationships` rows with `relationship_type = 'PARENT_OF'`; one-parent enforced by the `uq_action_relationship_parent` partial UNIQUE index, membership and acyclicity by migration 035's triggers |

**Reevaluation rule**: an Action may be evaluated multiple times (e.g. a
policy reload, a manual re-check). Every evaluation produces a **new**
immutable Decision row referencing the same `action_id`. The engine never
recalculates or overwrites a prior Decision. Exactly one Decision is the
"authorization basis" for any given Execution — recorded by
`Execution.decision_id`.

**Deletion/archival**: Projects are archived (`ProjectStatus.ARCHIVED`), never
hard-deleted. Actions, Decisions, Approvals, and Executions are historical
records and are never cascade-deleted — every FK above is a plain
`REFERENCES`, with no `ON DELETE CASCADE`, matching Phase 0's existing
`audit_log` immutability stance. No `DELETE` helper exists in
`voscus.db.domain_store` for any of these tables.

---

## 7. Action

### Purpose

The Phase 1 governance envelope around one proposed operation. Wraps the
frozen Phase 0 engine `Action` (`voscus.engine.action_schema.Action`)
without modifying it.

### Action: Engine Compatibility

`voscus.domain_model.action.Action` reuses the engine's own `ActionContext`,
`ActionPermissions`, and `ActionReversibility` value objects **unchanged**
for `context`, `permissions`, and `reversibility` — the exact fields the
risk engine, decision floors, and blast-radius calculator read
(`context.goal/plan/environment`, `permissions.*`, `reversibility.*`). This
makes `to_engine_action()` a lossless, trivially-correct projection: nothing
the engine depends on can drift between the canonical and engine
representations, because they are the same objects, not copies.

```python
canonical.to_engine_action()   # -> voscus.engine.action_schema.Action
Action.from_engine_action(engine_action, actor=..., source=..., target=...)
```

Round-trip is exact for every field the engine reads. `Action.parameters` IS
the engine's `payload` (same dict, different name — see "field disambiguation"
below).

**Persistence note**: the `actions` table only ever stored the compact
projection (`agent_id`, `action_type`, `target_system`, `target_resource`,
`payload_json`) — it never persisted `context`/`permissions`/`reversibility`.
The full envelope has always been recoverable from the `action_recorded`
audit-log event's `metadata_json.action` (which
`DatabaseService.persist_evaluation()` has always written in full).
`voscus.db.domain_store.load_canonical_action()` reconstructs a full
canonical `Action` from exactly that existing data — a pure read-side
adapter; no Phase 0 write path was changed.

### Field disambiguation (resolving Phase 1 brief's required ambiguities)

| Concept | Field | Meaning |
|---|---|---|
| Blast-radius / policy input | `execution_scope` (enum: local/repository/tenant/production/organization/global) | The engine's own scope vocabulary — governs risk floors and policy matching. |
| Fine-grained target context | `target.scope` (free string, optional) | A connector-supplied label (e.g. a branch name or account tier) — **not** used for risk scoring. Distinct from `execution_scope`. |
| Origin vs. identity | `initiated_by` vs. `actor` | **Different questions, both stored.** `initiated_by` answers *what kind of system started this* (`agent`, `operator`, `policy_system`, `recovery_system`, `connector`, `external_api`); `actor.actor_id` answers *who*. Neither is derivable from the other — `policy_system`, `recovery_system` and `connector` all appear as `actor_type="system"`. Never store an id in `initiated_by`. |
| `Action.initiated_by` vs. `Run.initiated_by` | same name, different meaning | `Action.initiated_by` is an **origin category** from the closed vocabulary above. `Run.initiated_by` is an **actor id** (`start_run` passes the authenticated `agent_id`). `Run.initiated_by="agent-1"` and `Action.initiated_by="agent"` are both correct simultaneously. Neither is ever copied into the other. |
| Deployment environment | `context.environment` (free non-empty string) | Kept **open vocabulary**, not a closed enum — Phase 0 already validates this as "any non-empty string" and connectors report arbitrary environment names (`"prod-us-east"`, `"qa2"`, …). Locking it to an enum would be a Phase 0 behavior change, which is out of scope. Recommended convention: `local`/`dev`/`staging`/`production`. |
| Blast radius (computed) | *not stored on Action* | Blast radius is a per-evaluation output, stored on `Decision.evidence.blast_radius` — it is derived, not an Action property. |

### Payload / parameters / sensitive-data handling

- `parameters` (== engine `payload`) is stored **inline**, JSON-serializable,
  capped at **65,536 bytes** encoded (`MAX_PARAMETERS_BYTES`) — a new Phase 1
  safeguard; Phase 0's engine payload itself has no such cap (its own
  defenses are the policy engine's `payload_contains_regex` scan limits).
- `metadata` is capped at **16,384 bytes** (`MAX_METADATA_BYTES`).
- **Sensitive data**: `parameters` and `metadata` must never contain secrets,
  credentials, tokens, or unredacted PII. Connectors are responsible for
  redaction before constructing a canonical `Action`. Phase 0's
  `payload_contains_regex` hard-block policies still apply to `parameters`
  once mapped into the engine payload — this is not weakened.

### Field table

| Field | Type | Required | Default | Description | Mutable | Sensitivity |
|---|---|---|---|---|---|---|
| `action_id` | string (UUID) | yes | generated (uuid7) | Identity. | no (immutable record) | low |
| `schema_version` | string | yes | `"1.0"` | Frozen schema marker. | no | low |
| `project_id` | string\|null | no | `null` | Owning Project. | no | low |
| `session_id` | string\|null | no | `null` | Owning Session. | no | low |
| `run_id` | string\|null | no | `null` | Owning Run. | no | low |
| `initiated_by` | ActionOrigin\|null | no | `null` | **Origin category** that started this Action — not actor identity (see §7 disambiguation). `null` = not recorded. | no | low |
| `actor` | ActorRef | yes | — | Who proposed/executed this. | no | medium (may include principal) |
| `action_type` | ActionType | yes | — | Universal action category. | no | low |
| `target` | TargetRef | yes | — | What is being acted on. | no | medium |
| `execution_scope` | ExecutionScope | yes | — | Blast-radius/policy input. | no | low |
| `context` | ActionContext (goal/plan/environment) | yes | — | Intent + environment; engine risk input. | no | medium (goal/plan may be free text) |
| `permissions` | ActionPermissions (roles/can_override/requires_approval) | yes | — | Permission posture; engine risk input. | no | low |
| `reversibility` | ActionReversibility (is_reversible/difficulty/time_estimate) | yes | — | Rollback characteristics; engine risk input. | no | low |
| `parameters` | object | yes | — | Canonical payload, capped 64 KiB. | no | **high** — must not contain secrets |
| `requested_at` | datetime | yes | now | Agent-declared time (advisory). | no | low |
| `source` | string | yes | — | Ingress/connector identifier. | no | low |
| `metadata` | object | no | `{}` | Extension point, capped 16 KiB. | no | medium |

`ActorRef` sub-fields: `actor_type` (ActorType, required), `actor_id` (string,
required — same value the engine reads as `agent_id`), `agent_name`,
`agent_version`, `principal` (all optional strings).

`TargetRef` sub-fields: `resource_type`, `resource_id`, `provider` (all
required strings — `provider`/`resource_id` are the engine's
`target_system`/`target_resource`), `scope` (optional string).

### Example

```json
{
  "action_id": "019f8859-6db0-73e6-b6b1-3fbb5f88a4a6",
  "schema_version": "1.0",
  "project_id": "019f8859-f132-7303-bd03-0125bd5fca4a",
  "session_id": null,
  "run_id": null,
  "actor": { "actor_type": "agent", "actor_id": "agent-1", "agent_name": "claude-code", "agent_version": "5.0", "principal": null },
  "action_type": "code_write",
  "target": { "resource_type": "pull_request", "resource_id": "repo:org/project", "provider": "github", "scope": null },
  "execution_scope": "repository",
  "context": { "goal": "Update the README", "plan": null, "environment": "staging" },
  "permissions": { "roles": ["engineer"], "can_override": false, "requires_approval": false },
  "reversibility": { "is_reversible": true, "difficulty": "easy", "time_estimate": null },
  "parameters": {},
  "requested_at": "2026-07-22T12:00:00+00:00",
  "source": "github",
  "metadata": {}
}
```

---

## 8. Project

### Purpose

The top-level Voscus governance boundary — typically one repository,
service, or deployment. One Project owns identity, description, status, and
(optionally) a bound policy.

### Requirements answered

- **One repository = one Project?** Not enforced structurally, but this is
  the expected common case; a Project may also span multiple connectors
  (e.g. one GitHub repo + one cloud account under shared governance).
- **Multiple connectors per Project?** Yes — nothing in this schema limits a
  Project to one connector; `Action.target.provider` varies freely within a
  Project.
- **Policy assignment**: `default_policy_id` / `default_policy_version` are
  mutable fields on the live Project record (not versioned themselves —
  Decision records the exact `policy_version` that evaluated each Action, so
  historical reproducibility does not depend on Project's current pointer).
- **Archival**: sets `status = archived`. Archiving a Project does **not**
  delete or alter any historical Session/Run/Action/Decision/Approval/
  Execution — see §6 "Deletion/archival".
- **No Organization object**: Phase 0 has zero multi-tenant/organization
  concept anywhere in the codebase (one global `PolicyProvider` per
  deployment). Adding one now would be speculative; Project is deliberately
  the top-level boundary until a real multi-tenant need is demonstrated.

### Field table

| Field | Type | Required | Default | Description | Mutable | Sensitivity |
|---|---|---|---|---|---|---|
| `project_id` | string (UUID) | yes | generated | Identity. | no | low |
| `schema_version` | string | yes | `"1.0"` | | no | low |
| `name` | string | yes | — | Display name. | yes | low |
| `description` | string\|null | no | `null` | | yes | low |
| `status` | ProjectStatus | yes | `active` | active → archived (§11.1). | yes (status transition) | low |
| `default_policy_id` | string\|null | no | `null` | | yes | low |
| `default_policy_version` | string\|null | no | `null` | | yes | low |
| `settings` | object | no | `{}` | Extension point, capped 16 KiB. | yes | medium |
| `metadata` | object | no | `{}` | Extension point, capped 16 KiB. | yes | medium |
| `created_at` | datetime | yes | now | | no | low |
| `updated_at` | datetime | yes | now | Must be ≥ `created_at`. | yes | low |
| `created_by` | string\|null | no | `null` | | no | low |

### Example

```json
{
  "project_id": "019f8859-f132-7303-bd03-0125bd5fca4a",
  "schema_version": "1.0",
  "name": "voscus-core",
  "description": "Voscus Core governance engine repository",
  "status": "active",
  "default_policy_id": null,
  "default_policy_version": null,
  "settings": {},
  "metadata": {},
  "created_at": "2026-07-22T12:00:00+00:00",
  "updated_at": "2026-07-22T12:00:00+00:00",
  "created_by": "alice"
}
```

---

## 9. Session

### Purpose

A bounded period of related agent/human activity within one Project — one
agent conversation, one IDE session, one automation session.

### Session vs. Run

A **Session** groups related **Runs**; it has a lighter-weight outcome of its
own — `pending` / `active` / `completed` / `failed` / `cancelled` / `expired`
(see migration 027_session_status_vocabulary.sql). A **Run** is one bounded
attempt with an outcome (`succeeded`/`failed`/…). One Session may contain
**many** Runs (e.g. a long IDE session with several distinct agent tasks).
Sessions may not be reopened once terminal in this schema (no `active`
transition out of `completed`/`failed`/`cancelled`/`expired` — see §11.2); a
new Session should be created instead. External provider session IDs are stored in
`external_session_id` (e.g. an IDE's own session token), kept distinct from
Voscus's own `session_id`.

### Field table

| Field | Type | Required | Default | Description | Mutable | Sensitivity |
|---|---|---|---|---|---|---|
| `session_id` | string (UUID) | yes | generated | Identity. | no | low |
| `schema_version` | string | yes | `"1.0"` | | no | low |
| `project_id` | string (UUID) | yes | — | Owning Project. | no | low |
| `external_session_id` | string\|null | no | `null` | Provider-native session id. | no | low |
| `actor` | ActorRef | yes | — | Who this session belongs to. | no | medium |
| `source` | string | yes | — | Ingress identifier (e.g. `"vscode"`, `"cli"`). | no | low |
| `status` | SessionStatus | yes | `active` | §11.3. | yes (status transition) | low |
| `started_at` | datetime | yes | now | | no | low |
| `ended_at` | datetime\|null | no | `null` | Required when status is terminal (`completed`/`failed`/`cancelled`/`expired`). | yes (set once) | low |
| `failure_code` | string\|null | no | `null` | Required (with/without `failure_summary`) when status is `failed`; forbidden otherwise. | yes (set once) | low |
| `failure_summary` | string\|null | no | `null` | Required (with/without `failure_code`) when status is `failed`; forbidden otherwise. | yes (set once) | low |
| `metadata` | object | no | `{}` | Capped 16 KiB. | yes | medium |
| `created_at` | datetime | yes | now | | no | low |

### Example

```json
{
  "session_id": "019f8863-635b-70d1-a0ad-31ea0cfc5e6c",
  "schema_version": "1.0",
  "project_id": "019f8859-f132-7303-bd03-0125bd5fca4a",
  "external_session_id": "vscode-session-abc123",
  "actor": { "actor_type": "agent", "actor_id": "agent-1", "agent_name": null, "agent_version": null, "principal": null },
  "source": "vscode",
  "status": "active",
  "started_at": "2026-07-22T12:00:00+00:00",
  "ended_at": null,
  "metadata": {},
  "created_at": "2026-07-22T12:00:00+00:00"
}
```

---

## 10. Run

### Purpose

One bounded agent attempt, workflow invocation, job, or task execution
within a Session. A Run contains **one or more** Actions.

### Requirements answered

- **Multiple Actions per Run**: yes; unordered by the schema itself (no
  explicit sequence field on Action) — ordering, when needed, is derivable
  from `Action.requested_at` or the audit log's `rowid` chain.
- **Retries**: a retry creates a **new** Run (`retry_of_run_id` points at the
  original) rather than mutating the historical attempt — matching the same
  immutable-history principle applied to Decisions/Executions.
- **Parent/child**: `parent_run_id` supports a sub-run hierarchy (e.g. a
  top-level agent task spawning sub-tasks) independent of the retry
  relationship; both may be set, but neither may reference the Run's own id
  (self-reference is rejected).
- `sequence_number` is optional, for callers that want explicit ordering
  among sibling runs (e.g. retries 1, 2, 3).

### Field table

| Field | Type | Required | Default | Description | Mutable | Sensitivity |
|---|---|---|---|---|---|---|
| `run_id` | string (UUID) | yes | generated | Identity. | no | low |
| `schema_version` | string | yes | `"1.0"` | | no | low |
| `project_id` | string (UUID) | yes | — | | no | low |
| `session_id` | string (UUID) | yes | — | | no | low |
| `external_run_id` | string\|null | no | `null` | Provider-native run/job id. | no | low |
| `run_type` | string | yes | — | e.g. `"agent_task"`, `"ci_job"`. | no | low |
| `status` | RunStatus | yes | `pending` | §11.4. | yes (status transition) | low |
| `initiated_by` | string | yes | — | **Actor id** that started the run — NOT an origin category. Distinct from `Action.initiated_by`; see §7 disambiguation. | no | low |
| `started_at` | datetime\|null | no | `null` | | yes (set once) | low |
| `completed_at` | datetime\|null | no | `null` | Required iff status is terminal. | yes (set once) | low |
| `failure_code` | string\|null | no | `null` | Required iff status is `failed`. | yes (set once) | low |
| `failure_summary` | string\|null | no | `null` | Required iff status is `failed`. | yes (set once) | medium |
| `parent_run_id` | string\|null | no | `null` | Sub-run hierarchy. | no | low |
| `retry_of_run_id` | string\|null | no | `null` | Retry lineage. | no | low |
| `sequence_number` | int\|null | no | `null` | ≥ 0. | no | low |
| `metadata` | object | no | `{}` | Capped 16 KiB. | yes | medium |
| `created_at` | datetime | yes | now | | no | low |
| `updated_at` | datetime | yes | now | | yes | low |

### Example

```json
{
  "run_id": "019f8859-f132-7303-bd03-012736d53166",
  "schema_version": "1.0",
  "project_id": "019f8859-f132-7303-bd03-0125bd5fca4a",
  "session_id": "019f8863-635b-70d1-a0ad-31ea0cfc5e6c",
  "external_run_id": null,
  "run_type": "agent_task",
  "status": "succeeded",
  "initiated_by": "agent-1",
  "started_at": "2026-07-22T12:00:00+00:00",
  "completed_at": "2026-07-22T12:05:00+00:00",
  "failure_code": null,
  "failure_summary": null,
  "parent_run_id": null,
  "retry_of_run_id": null,
  "sequence_number": null,
  "metadata": {},
  "created_at": "2026-07-22T12:00:00+00:00",
  "updated_at": "2026-07-22T12:05:00+00:00"
}
```

---

## 11. Decision

### Purpose

The immutable result produced by the deterministic policy/risk engine for
one Action. `voscus.domain_model.decision.Decision` wraps
`voscus.engine.orchestrator.EvaluationResult` /
`voscus.engine.decision_engine.DecisionResult` — every field is derived
from a real evaluation via `Decision.from_evaluation(...)`, never
independently recomputed.

### Decision vocabulary (deviation from the Phase 1 brief, documented and justified)

The Phase 1 brief's suggested vocabulary is three-valued: `ALLOW` / `DENY` /
`ESCALATE`. **This repository does not adopt it.** Phase 0's engine already
ships a load-bearing, tested, four-valued vocabulary —
`ALLOW` / `WARN` / `ESCALATE` / `BLOCK`
(`voscus.engine.types.FinalDecision`, re-exported unchanged as
`DecisionOutcome`) — with:

- `WARN` as a distinct intermediate severity (risk > 0.50 threshold), used
  throughout the risk engine, decision engine, database CHECK constraints,
  audit log, CLI (`voscus audit log --decision`), and roughly 1,500 existing
  tests;
- `BLOCK` as the hard-deny terminal (irreversible production `data_mutate`,
  detected secrets, policy hard-blocks) — this is the practical equivalent
  of the brief's `DENY`.

Collapsing `WARN` into `ALLOW`/`BLOCK`, or renaming `BLOCK` to `DENY`, would
require rewriting `voscus.engine.decision_engine` — explicitly forbidden by
this task's constraints ("Do not rewrite the deterministic engine", "Do not
weaken existing fail-closed behaviour") — and would silently change the
meaning of every historical audit record. The canonical rule instead is:
**one vocabulary, everywhere** — `ALLOW`/`WARN`/`ESCALATE`/`BLOCK` is used
by the engine, the canonical `Decision.outcome`, the JSON Schema, the
database, and this document. The legacy string `REQUIRE_APPROVAL` was already
retired at the database layer in Phase 0 (migration `003_escalate_rename`)
in favor of `ESCALATE`, and remains retired here.

**Where `DENY` lives.** The execution layer *does* use a three-valued
authorization vocabulary — but as a **derived `AuthorizationDisposition`
(`ALLOW`/`ESCALATE`/`DENY`)**, not as a Decision outcome. The Decision keeps its
original four-valued engine outcome (with warnings/reason codes/evidence intact);
`voscus.domain_model.relationships.authorization_disposition(decision)` maps it
deterministically — `ALLOW`/`WARN`→`ALLOW`, `ESCALATE`→`ESCALATE`,
`BLOCK`→`DENY` — and the execution state machine consumes only that. This is the
clean separation between the immutable engine verdict and the execution
authorization decision; see §14 and docs/execution-state-machine.md.

### Reevaluation

A Decision is **never** mutated or recalculated in place. Re-evaluating an
Action (policy reload, manual re-check, new engine version) produces a
**new** Decision row referencing the same `action_id`; the prior Decision is
untouched. `engine_version` and `policy_version` are recorded on each
Decision precisely so a historical result stays reproducible/explainable
even after the live engine or policy changes.

### Field table

| Field | Type | Required | Default | Description | Mutable | Sensitivity |
|---|---|---|---|---|---|---|
| `decision_id` | string (UUID) | yes | generated | Identity. | no (immutable record) | low |
| `schema_version` | string | yes | `"1.0"` | | no | low |
| `action_id` | string (UUID) | yes | — | The evaluated Action. | no | low |
| `project_id`/`session_id`/`run_id` | string\|null | no | `null` | Denormalized from the Action, for audit querying. | no | low |
| `outcome` | DecisionOutcome | yes | — | `ALLOW`\|`WARN`\|`ESCALATE`\|`BLOCK`. | no | low |
| `risk_score` | float [0,1] | yes | — | == `risk_scores.overall_risk`. | no | low |
| `risk_level` | `low`\|`medium`\|`high` | yes | derived | Bucketed from `risk_score` using the *same* 0.50/0.79 thresholds as the engine's WARN/ESCALATE floors (`voscus.engine.decision_engine.RISK_THRESHOLD_MEDIUM/HIGH`) — can never disagree with the engine. | no | low |
| `reason_codes` | tuple[string] | no | `()` | == `triggered_rules` (policy rule ids). | no | low |
| `explanation` | string | yes | — | Human-readable. | no | low |
| `policy_id` | string\|null | no | `null` | Policy set name. | no | low |
| `policy_version` | string | yes | — | Exact policy content version evaluated. | no | low |
| `engine_version` | string | yes | `ENGINE_VERSION` | Exact engine build (`voscus.engine.decision_engine.ENGINE_VERSION`). | no | low |
| `evaluated_at` | datetime | yes | — | Immutable evaluation time. | no | low |
| `requires_approval` | bool | yes | derived | True iff `outcome == ESCALATE`. | no | low |
| `approval_requirements` | object\|null | no | `null` | Reserved for future quorum/condition metadata. | no | low |
| `evidence` | object | no | `{}` | `risk_scores`, `blast_radius`, `policy_decision`, etc. — capped 64 KiB. | no | medium |
| `metadata` | object | no | `{}` | Capped 16 KiB. | no | medium |

### Example

```json
{
  "decision_id": "d5520c3d-287a-4479-a31f-41be70f4bd5b",
  "schema_version": "1.0",
  "action_id": "11111111-1111-4111-8111-111111111111",
  "project_id": null, "session_id": null, "run_id": null,
  "outcome": "ESCALATE",
  "risk_score": 0.42,
  "risk_level": "low",
  "reason_codes": ["force-escalate"],
  "explanation": "Requires approval due to policy: force-escalate",
  "policy_id": null,
  "policy_version": "2026.06.09",
  "engine_version": "0.2.0",
  "evaluated_at": "2026-07-22T12:00:01+00:00",
  "requires_approval": true,
  "approval_requirements": null,
  "evidence": { "risk_scores": { "...": "..." }, "blast_radius": { "...": "..." } },
  "metadata": {}
}
```

---

## 12. Approval

### Purpose

A reviewer's response to one `ESCALATE` Decision.

### Persistence mapping

`Approval.approval_id` **is** `escalations.escalation_id` — Phase 0's
service layer already treats them as the same identifier
(`DatabaseService.resolve_approval(approval_id=...)` operates directly on
`escalations.escalation_id`). This schema does not rename the table or
introduce a parallel one. Migration `007_approval_envelope.sql` adds
`expired` to the status vocabulary and adds `schema_version`/`project_id`/
`reviewer`/`review_outcome`/`reason`/`expires_at` columns as a live-record
projection of the same data Phase 0 already captures immutably in
`audit_log.human_review_json` — matching the "decisions vs. audit_log"
precedent in `docs/database.md`. Phase 0's existing `resolve_escalation()`
write path is unmodified and does not yet populate these new columns
directly; `voscus.db.domain_store.load_approval()` falls back to
`audit_log.human_review_json` for `reviewer`/`review_outcome`/`reason` when
they are `NULL`, so reads remain fully compatible with every existing
Phase 0 record.

### Field naming: `review_outcome`, not `decision`

Per the brief's explicit instruction, the reviewer's outcome field is named
`review_outcome` (`"approved"`/`"rejected"`), never `decision` — avoiding
collision with the engine's `Decision` object. `review_outcome` must equal
`status.value` when `status` is `APPROVED`/`REJECTED`, and must be `None`
otherwise (enforced in `Approval.__post_init__`).

### Cardinality

Zero or more Approval rows may reference the same Decision at the schema
level (no uniqueness constraint) — this leaves room for a future
multi-reviewer/quorum workflow. **Current application logic creates at most
one** Approval per `ESCALATE` Decision (`DatabaseService.persist_evaluation`
calls `create_escalation` exactly once). Multi-party approval workflows are
explicitly not built in this task.

### Expiry

`expires_at` is optional. An Approval is **effectively expired** the moment
`now > expires_at`, regardless of its stored `status` — even if nobody has
explicitly transitioned it to `EXPIRED` yet (`Approval.is_expired_as_of`).
`authorize_execution` (§14) checks this directly, so a stale `PENDING`/
`APPROVED` row can never silently authorize an Execution after its deadline.

### An Approval is a SINGLE-USE execution authorization

**An Approval is not a reusable permit.** It authorizes **at most one**
Execution, ever — across the HTTP API, the shipped SDK, `AgentRuntime`, the
GitHub gateway, and the guarded filesystem/shell/Git executors alike. Spending
it is part of authorizing an Execution, not a separate bookkeeping step:
consumption and `PENDING -> AUTHORIZED` commit in one transaction, or neither
happens.

The persistence columns behind this live on `escalations` (§12.3) and are not
surfaced on the `Approval` value object, because they describe the
*authorization event* rather than the reviewer's response:
`authorization_consumed_at`, `authorization_execution_id`,
`authorization_capability_id`, and `authorization_superseded_at`. Code deciding
whether an Approval may still authorize must therefore consult
`voscus.approvals.authorization` (or `ExecutionService.create_retry`, which
does), never a reconstructed `Approval` alone.

Consequences worth stating plainly:

- a **second** Execution presenting the same Approval is refused with
  `approval_already_consumed` and stays `PENDING`;
- a **retry** of an ESCALATE Execution whose parent reached `AUTHORIZED` needs a
  **new Decision and a new Approval** — the parent spent the original. Re-evaluate
  the Action and create a new *root* Execution under the new Decision rather than
  attaching the fresh Approval to the old retry lineage;
- a pre-authorization cancellation leaves the Approval unspent, so it may still
  authorize exactly one Execution;
- authorizations made through the HTTP API record an `api_authorization_<uuid>`
  marker, not a `cap_<uuid>` connector capability. That API mints no bearer
  token, and such a marker can never be re-minted into one — the crash-window
  capability recovery refuses any identifier without the `cap_` prefix.

Migration 030 enforces the same invariant in SQLite, so it holds even against
direct SQL (see `docs/database.md`).

### An Approval only authorizes its exact Decision/Action

`validate_approval_matches_decision` (and `authorize_execution`) reject an
Approval whose `decision_id` or `action_id` do not match — including the
case where the underlying Action was superseded (a new Action, therefore a
new Decision, was created; the old Approval cannot carry over — see the
Action invariant "changing the semantic content of an Action creates a new
Action ID").

### Field table

| Field | Type | Required | Default | Description | Mutable | Sensitivity |
|---|---|---|---|---|---|---|
| `approval_id` | string (UUID) | yes | generated | == `escalations.escalation_id`. | no | low |
| `schema_version` | string | yes | `"1.0"` | | no | low |
| `decision_id` | string (UUID) | yes | — | The ESCALATE Decision this responds to. | no | low |
| `action_id` | string (UUID) | yes | — | Must match `decision.action_id`. | no | low |
| `project_id` | string\|null | no | `null` | | no | low |
| `status` | ApprovalStatus | yes | `pending` | §11.5. | yes (status transition) | low |
| `reviewer` | string\|null | no | `null` | Self-asserted; not an authenticated identity in Phase 0/1. | yes (set once) | medium |
| `review_outcome` | `approved`\|`rejected`\|null | no | `null` | Must equal `status` when terminal-by-response. | yes (set once) | low |
| `reason` | string\|null | no | `null` | | yes (set once) | medium |
| `conditions` | object\|null | no | `null` | Optional constraints on execution. | yes (set once) | medium |
| `requested_at` | datetime | yes | now | | no | low |
| `responded_at` | datetime\|null | no | `null` | Required iff status is `approved`/`rejected`. | yes (set once) | low |
| `expires_at` | datetime\|null | no | `null` | | no | low |
| `metadata` | object | no | `{}` | Capped 16 KiB. | yes | medium |

### Example

```json
{
  "approval_id": "dd91e6c0-f57c-4f47-99ae-02c9acc3536c",
  "schema_version": "1.0",
  "decision_id": "d5520c3d-287a-4479-a31f-41be70f4bd5b",
  "action_id": "11111111-1111-4111-8111-111111111111",
  "project_id": null,
  "status": "approved",
  "reviewer": "alice",
  "review_outcome": "approved",
  "reason": "looks fine",
  "conditions": null,
  "requested_at": "2026-07-22T12:00:01+00:00",
  "responded_at": "2026-07-22T12:05:00+00:00",
  "expires_at": null,
  "metadata": {}
}
```

---

## 13. Execution

### Purpose

The record of an actual attempt to carry out an Action after Voscus
authorized it. **New in Phase 1.** Its status follows the strict execution
state machine — **see the dedicated `docs/execution-state-machine.md` for the
full lifecycle, authorization rules, retry/idempotency/reconciliation/
concurrency semantics, audit events, and API error codes.** This section
documents the record fields; that document is authoritative for behavior.

### Execution never implies success

An Execution's mere existence proves nothing about outcome — only `status ==
SUCCEEDED` does. The model explicitly supports: allowed-but-never-executed (no
Execution row); approved-but-expired-before-dispatch (`start_execution`
transitions to `CANCELLED`); attempted-and-failed (`failed`); timed out
(`timed_out`); unknown connector outcome (`unknown` — **never** recorded as
`succeeded`); success (`succeeded`); and duplicate-execution prevention via the
the required idempotency key plus one-root-per-Decision and linear-retry
constraints.

### Field table

`ExecutionService` is the sole writer of `status` and the lifecycle timestamps;
they are not caller-mutable. "State-set" below means "set once by the service
when the corresponding state is entered."

| Field | Type | Required | Default | Description | Mutable | Sensitivity |
|---|---|---|---|---|---|---|
| `execution_id` | string (UUID) | yes | generated | Identity. | no | low |
| `schema_version` | string | yes | `"1.0"` | | no | low |
| `action_id` | string (UUID) | yes | — | | no | low |
| `decision_id` | string (UUID) | yes | — | The authorizing Decision. | no | low |
| `approval_id` | string\|null | no | `null` | Required (APPROVED, unexpired) for an ESCALATE disposition; must be null for ALLOW. | no | low |
| `project_id`/`session_id`/`run_id` | string\|null | no | `null` | Denormalized. | no | low |
| `status` | ExecutionStatus | yes | `pending` | §15.5; owned by ExecutionService. | service-only | low |
| `executor_type` | string | yes | — | Kind of trusted executor (e.g. `connector`). | no | low |
| `executor_id` | string | yes | — | Identifier of the specific executor/connector. | no | low |
| `request_id` | string | yes | — | Traceability id (printable ASCII, ≤128); never an idempotency key. | no | low |
| `request_fingerprint` | string | yes | server-computed | SHA-256 over the canonical semantic request fields. Never a caller input. | no | low |
| `idempotency_key` | string\|null | yes for new rows | required | Printable ASCII, maximum 256 characters. Physical nullability exists only for legacy rows; uniqueness scope `(project_id, idempotency_key)`. | no | low |
| `retry_of_execution_id` | string\|null | no | `null` | Set when this retries an earlier FAILED/CANCELLED execution. | no | low |
| `attempt_number` | int (≥1) | yes | `1` | Incremented per retry. | no | low |
| `authorized_at` | datetime\|null | no | `null` | Set at AUTHORIZED. | state-set | low |
| `started_at` | datetime\|null | no | `null` | Set at EXECUTING. | state-set | low |
| `completed_at` | datetime\|null | no | `null` | Set at every terminal state (SUCCEEDED/FAILED/CANCELLED). | state-set | low |
| `timed_out_at` | datetime\|null | no | `null` | Set at TIMED_OUT. | state-set | low |
| `unknown_at` | datetime\|null | no | `null` | Set at UNKNOWN. | state-set | low |
| `cancelled_at` | datetime\|null | no | `null` | Cancellation-specific timestamp, set with completed_at at CANCELLED. | state-set | low |
| `last_reconciliation_attempt_at` | datetime\|null | no | `null` | Updated on every reconciliation attempt (resolved or not). | state-set | low |
| `result_summary` | string\|null | no | `null` | | state-set | medium |
| `result_reference` | string\|null | no | `null` | Pointer to a full result (commit SHA, transaction id), not an inline large payload. | state-set | medium |
| `failure_code` | string\|null | no | `null` | Required at FAILED; forbidden otherwise. | state-set | low |
| `failure_summary` | string\|null | no | `null` | | state-set | medium |
| `cancellation_reason` | string\|null | no | `null` | Required at CANCELLED; forbidden otherwise. | state-set | medium |
| `observed_effects` | object\|null | no | `null` | Structured, redacted description of what changed. | state-set | **high** — no secrets / raw connector dumps |
| `metadata` | object | no | `{}` | Capped 16 KiB. | no | medium |
| `created_at` | datetime | yes | now | | no | low |

### Example

```json
{
  "execution_id": "019f885a-8220-767f-b0ac-5527c0293db3",
  "schema_version": "1.0",
  "action_id": "11111111-1111-4111-8111-111111111111",
  "decision_id": "d5520c3d-287a-4479-a31f-41be70f4bd5b",
  "approval_id": "dd91e6c0-f57c-4f47-99ae-02c9acc3536c",
  "project_id": null, "session_id": null, "run_id": null,
  "status": "succeeded",
  "executor_type": "connector",
  "executor_id": "github-1",
  "request_id": "req-9a1c",
  "request_fingerprint": "8f14e45fceea167a5a36dedd4bea2543...",
  "idempotency_key": "idem_019f885a-821f-76cc-a084-19ea89e0fdc7",
  "retry_of_execution_id": null,
  "attempt_number": 1,
  "authorized_at": "2026-07-22T12:05:58+00:00",
  "started_at": "2026-07-22T12:06:00+00:00",
  "completed_at": "2026-07-22T12:06:03+00:00",
  "timed_out_at": null,
  "unknown_at": null,
  "cancelled_at": null,
  "last_reconciliation_attempt_at": null,
  "result_summary": "Merged PR #42",
  "result_reference": "commit:9f3a1c2",
  "failure_code": null,
  "failure_summary": null,
  "cancellation_reason": null,
  "observed_effects": null,
  "metadata": {},
  "created_at": "2026-07-22T12:05:55+00:00"
}
```

---

## 14. Authorization chain (Execution invariants)

The execution layer consumes the derived **AuthorizationDisposition**
(`authorization_disposition(decision)`: ALLOW/WARN→ALLOW, ESCALATE→ESCALATE,
BLOCK→DENY), not the engine's four-valued outcome. The pure check
`voscus.domain_model.relationships.assert_execution_authorized` (deterministic,
`now` supplied by the caller) and the transactional
`ExecutionService.authorize_execution` (which additionally audits rejections and
raises the specific API error codes) enforce:

| Disposition | Approval state | Authorized? |
|---|---|---|
| `DENY` (BLOCK) | (any) | **No** — always rejected |
| `ALLOW` (ALLOW/WARN) | none | **Yes** |
| `ALLOW` (ALLOW/WARN) | approval present | **No** — an ALLOW execution must not carry an Approval |
| `ESCALATE` | none | **No** (`approval_required`) |
| `ESCALATE` | wrong `decision_id`/`action_id` (superseded Action) | **No** |
| `ESCALATE` | `status != APPROVED` (pending/rejected/cancelled) | **No** (`approval_required`) |
| `ESCALATE` | `APPROVED` but `now > expires_at` | **No** (`approval_expired`) |
| `ESCALATE` | `APPROVED`, matching ids, not expired | **Yes** |

Authorization is re-checked at dispatch: an Approval that expires between
`AUTHORIZED` and `start_execution` transitions the Execution to `CANCELLED`
(`approval_expired_before_dispatch`). See docs/execution-state-machine.md §7.

---

## 15. Lifecycle and state-transition tables

### 15.1 Project

```
active ──(archive)──▶ archived
```

No transition out of `archived`, and this is now enforced twice: the transition
matrix (`voscus.domain_model.lifecycle_transitions.ALLOWED_PROJECT_TRANSITIONS`)
refuses the operation, and migration 039's `projects_status_is_forward_only`
trigger refuses the write. Re-activation would silently re-admit new Sessions to
a Project whose history was closed.

Archiving is **retention, not deletion**: no Session, Run, Action, Decision,
approval, execution or audit row is touched, and every historical read keeps
working. The single effect is that new Session creation under the Project is
refused; Sessions already open keep their own lifecycle and are **not**
cancelled. See `docs/phase2-scope.md` §5.6.

`project_id`, `schema_version`, `created_at` and `created_by` are immutable, also
structurally as of 039 (`projects_identity_is_immutable`). `name`, `description`
and `metadata` are the mutable descriptive fields.

### 15.2 Session (no reopen)

```
active ──(complete)──▶ completed
active ──(fail)───────▶ failed
active ──(cancel)─────▶ cancelled
active ──(timeout)────▶ expired
```

`ended_at` is required exactly when status is terminal (`completed`/`failed`/
`cancelled`/`expired`); `status` must stay `pending`/`active` while `ended_at`
is unset. `failure_code`/`failure_summary` are required exactly when status
is `failed`, forbidden otherwise. There is no transition back to `active` —
a new Session is created instead (see §9 "Session vs. Run").

`pending` remains a legal compatibility value. Migration 027 did not convert
migrated records to PENDING, and no managed Phase 2 lifecycle writer emits it.
Readers must continue to accept it, but it has **no modeled outgoing
transition** — there is no activation operation for it to be the source of.

It is not, however, unreachable: `domain_store.insert_session` accepts it
deliberately so fixtures and historical records can carry it (see
`docs/phase2-scope.md` §7).

Terminal states likewise have no outgoing transition, **including to
themselves**. Re-asserting a settled outcome under a new idempotency key is a new
request and is refused; an exact replay on the original key is a different
question, answered before the transition is considered at all. The complete
matrix, the replay rule, the terminal-evidence requirements and the child-Run
rule for `completed` are in `docs/phase2-scope.md` §7.

### 15.3 Run

```
running ──▶ succeeded
        ├──▶ failed
        ├──▶ cancelled
        └──▶ timed_out
```

Runs are created by the managed Phase 2 writer
`SessionRunLifecycleService.start_run`, which emits `running` with `started_at`
set — see `docs/phase2-scope.md` §7. `pending` remains a legal compatibility
value that no managed Phase 2 lifecycle writer emits; there is consequently no
modeled `pending → running` or `pending → cancelled` transition to describe.

As with Sessions, this is a statement about the managed writers, not about
reachability: `domain_store.insert_run` accepts `pending`, and
`test_no_phase2_path_produces_pending_but_the_value_stays_reserved` constructs
exactly such a Run to prove the value stays readable.

The matrix is now explicit and enforced by
`voscus.domain_model.lifecycle_transitions.ALLOWED_RUN_TRANSITIONS`, which is the
sole authority — `complete_run` keeps no membership guards of its own:

```
running ──▶ succeeded | failed | cancelled | timed_out
pending ──▶ (nothing)
terminal ─▶ (nothing, including itself)
```

`pending` therefore has no modeled outgoing transition **and none is enforced**:
completing a PENDING Run returns `409`, where the guarded UPDATE previously
matched `status IN ('pending','running')` and allowed it. Terminal states are
never reopened; re-asserting a settled outcome under a new idempotency key is a
new request and is refused, while an exact replay on the original key is a
separate question answered before the matrix is consulted.

`failed` and `cancelled` additionally require a non-empty summary; `succeeded`
and `timed_out` do not. Duration is derived from `started_at`/`completed_at` and
never stored. `sequence_number`, `parent_run_id` and `retry_of_run_id` stay
reserved, enforced on managed Runs by migration 040. See
`docs/phase2-scope.md` §7.

`completed_at` is required iff status ∈ {succeeded, failed, cancelled,
timed_out} (`TERMINAL_RUN_STATUSES`) and forbidden otherwise.
`failure_code`/`failure_summary` are required iff status is `failed`, and
forbidden otherwise. A completed (terminal) Run does not accept new Actions
in the application layer that owns Run-to-Action attachment — the schema
does not special-case this (Action.run_id is just a foreign key), so this is
documented as a Phase 1.x workflow rule, not a dataclass-level check, since
enforcing it would require read-before-write coordination this
schema-modeling task does not implement (see §1 scope boundary).

### 15.4 Approval

```
pending ──▶ approved
pending ──▶ rejected
pending ──▶ expired      (effective expiry; see §12 "Expiry" — may also be
                           computed without an explicit stored transition)
pending ──▶ cancelled
```

May only move out of `pending` once (Phase 0's `resolve_escalation` already
enforces "resolve exactly once" via a conditional `UPDATE ... WHERE status =
'pending'`, raising `EscalationNotPendingError`/`ApprovalAlreadyResolvedError`
on a second attempt — unchanged by this task). `responded_at` is required
iff status is `approved`/`rejected`.

### 15.5 Execution

```
pending ──▶ authorized ──▶ executing ──▶ succeeded
    │            │              ├──▶ failed
    │            ├──▶ failed     ├──▶ cancelled (executor-confirmed)
    │            └──▶ cancelled  ├──▶ timed_out ──▶ succeeded|failed|unknown
    ├──▶ failed                  └──▶ unknown ──▶ succeeded|failed
    └──▶ cancelled
```

Terminal: `succeeded`/`failed`/`cancelled` (require `completed_at`). Reconciliation:
`timed_out`/`unknown` (not terminal, not retryable — reconcile first). Notable:
**no `authorized → timed_out`** (timeout only after execution begins);
`executing → cancelled` needs positive executor confirmation; a terminal
Execution never leaves its state; a retry is a **new** Execution. The full
transition matrix, authorization, retry, idempotency, reconciliation, concurrency,
audit-event, and error-code specification lives in
**`docs/execution-state-machine.md`**, enforced solely by
`voscus.db.execution_service.ExecutionService`.

### 15.6 Decision

No lifecycle. Decision is immutable from construction (§11 "Reevaluation").

---

### Identity and time — the invariants a read model depends on

Cross-references `docs/phase2-scope.md` §7b, which carries the full contract.
Recorded here because these are properties of the domain model itself, not of one
API surface.

**Identity.** Every entity — Project, Session, Run, Action, action relationship,
Decision, Approval, Execution — has exactly one canonical identifier, minted by
the server and immutable for the life of the record. Identifiers are **opaque
strings**: the current generators (uuid7, and uuid4 for `decision_id` and
`escalation_id`) are a historical fact about when each writer was built, never a
format anything may parse or validate against. Phase 1 identifiers are preserved
as they are; conforming them to a newer shape would break references callers
already hold.

`approval_id` is the API and domain name for the persisted `escalation_id` —
one durable identifier, two names by layer, and no `approvals` table.

**Time.** Every timestamp is a UTC instant. New ones are written by server or
database code; a caller-supplied lifecycle timestamp is refused rather than
recorded. `Action.timestamp` is the one timestamp a caller *does* supply, and it
is never treated as evidence of when anything happened — `actions.created_at`,
written by the database, is.

The wire form is ISO 8601 with an explicit `+00:00`; `Z` is accepted on input
and never emitted. Comparisons between stored timestamps normalize first, because
the schema holds two shapes: values written explicitly by a service carry an
offset, while columns filled by SQLite's `DEFAULT CURRENT_TIMESTAMP` do not.
Once two such values share a date prefix, text order inverts them — `' '` sorts
before `'T'` — so any comparison done as strings silently ranks a later instant
lower.

**What cannot move** (migration 041): an identifier; a `created_at`, on every
entity; a `started_at`, in any direction including to null; a terminal timestamp
once written. A terminal status and its terminal timestamp must agree in both
directions, so a "completed" Session always has an end and an "active" one never
does. Ordering is enforced when a row is inserted as well as when it is updated,
and a value the database cannot read as a time is refused rather than stored.

Sessions and Runs express cancellation and expiry as `status` plus that single
terminal timestamp rather than as `cancelled_at` / `expired_at` columns, which
would be a second value free to contradict the first. `executions` keeps
per-outcome columns because its terminal vocabulary is genuinely richer.

**`last_activity_at`** is derived from committed records, never stored and never
supplied. Its full source list, exclusions and monotonicity guarantee are in
`docs/phase2-scope.md` §7b.

### Repository and service ownership — who may read, and with what scope

The read model has three layers, and the split is **structural rather than
conventional**: it is enforced by which arguments a method accepts, not by a rule
reviewers must remember.

**Repository / query layer** (`voscus.db.lifecycle_repository`,
`SqliteOperatorProjectRepository`, and `SqliteActionRelationshipRepository`)

- Performs SQL and row-to-read-model mapping.
- **Requires explicit typed scope arguments** — `AgentProjectScope` for an
  agent-owned read, `OperatorProjectScope` for a selected operator resource,
  and `OperatorContext` for deployment-wide operator listings. Never a
  caller-facing `project_key`, which is a lookup string and not an
  authorization subject.
- Reads no request headers, no Flask state, no credentials, no ambient globals.
- Does not decide whether a caller is an agent or an operator.
- **Never weakens a scope predicate when an argument is absent.** There is no
  `agent_id=None`, no `include_all_agents`, and no boolean that drops an
  ownership clause. Widening is impossible by signature, not by discipline.

**Service layer** (`SessionRunLifecycleService` for agents,
`ProjectOperatorService` / the compatibility name `ProjectOperatorReads` for
operators, and `ActionRelationshipService` for Action graph lifecycle)

- Owns authorization, ownership, hierarchy, lifecycle, filter validation, cursor
  validation, and non-disclosing error behaviour.
- Resolves `project_key → project_id` for HTTP callers, then calls the scoped
  query method with canonical ids.
- Calls the repository method matching the authenticated principal type. Agent
  and operator reads are **different methods on different classes**, so an
  agent-scoped query cannot be widened into a Project-wide one by changing an
  argument.
- Prevents a caller selecting a broader scope than their authority: a
  caller-supplied `agent_id` that disagrees with the authenticated one is
  refused rather than honoured.

**Route layer**

- Parses transport input, authenticates credentials, constructs an explicit
  service request, and maps typed service errors to HTTP responses.
- Contains no SQL, no hierarchy checks, no status-transition rules, and no
  ownership predicates.

**Two authorization dimensions, kept apart.** Project membership and agent
ownership are independent: neither absence implies the other. Operator authority
is deployment-scoped (§10.6 D8) — `project_id` selects the *resource being
queried*, never the operator's permission — so operator methods take no agent
argument at all, and agent methods require both dimensions.

**Vocabulary, since several of these are strings that look alike:**

| Term | What it is |
|---|---|
| `project_id` | the durable Voscus-generated Project identity; the sole FK target and **the authorization subject** |
| `project_key` | a caller-facing lookup string (header `X-Voscus-Project-Key`); scopes the idempotency namespace only. Several keys may resolve to one Project |
| agent ownership | `sessions.owner_agent_id` / `runs.owner_agent_id`; a second, independent dimension |
| operator authorization | a deployment-wide operator credential; not a per-Project grant |
| request id | `X-Request-ID`, one per HTTP attempt; correlation only, never authorization |
| idempotency key | one per mutation, reused across retries; scopes replay, never authorization |
| cursor token | an opaque signed page boundary. **Carries no authorization** — see §7c |

## 16. Compatibility policy

- **Phase 0 payloads remain fully compatible.** No Phase 0 request/response
  shape, database column, migration, or CLI output was changed. All 1,500
  pre-existing Phase 0 tests pass unmodified against this change (see the
  accompanying implementation summary for exact counts).
- **No API or database migration is required** to keep running Phase 0
  exactly as before — migrations `006`–`008` are purely additive (new
  tables, new nullable columns with safe defaults) and were verified against
  both a fresh database and a copy of the repository's actual
  `data/voscus.db`, preserving all existing rows and audit-hash-chain
  validity.
- **No fields were deprecated.** Nothing in Phase 0 was removed or renamed.
- **Adapters introduced**: `Action.to_engine_action()`/`from_engine_action()`
  (bidirectional, lossless for engine-relevant fields);
  `Decision.from_evaluation()` (one-directional, from a real
  `EvaluationResult`); `voscus.db.domain_store.load_canonical_action()`/
  `load_decision()`/`load_approval()` (read-side reconstruction from
  existing Phase 0 tables/audit-log data).

---

## 17. Known gaps / deferred items

- `escalations.reviewer`/`review_outcome`/`reason`/`expires_at` (added by
  migration 007) are not yet populated by Phase 0's existing
  `resolve_escalation()` write path — reads fall back to
  `audit_log.human_review_json`, which is always present for a resolved
  Phase 0 escalation. Wiring a write path directly into these columns is a
  Phase 1.x follow-up (would touch `voscus.db.store.resolve_escalation`,
  which this task deliberately leaves untouched).
- Run's "a completed Run must not accept new Actions" invariant is
  documented (§15.3) but not mechanically enforced by this schema layer —
  it belongs to whatever future service owns Run-to-Action attachment.
- No Flask routes, CLI commands, or approval-review UI were added for any of
  the seven objects, per this task's explicit scope boundary (§1).
- `context.environment` remains an open string rather than a closed enum —
  see §7. A future phase could tighten this with a documented, additive
  enum once real connector environment names are inventoried.
- UUIDv7 is used for all new Phase 1 identifiers; Phase 0's engine `Action.id`
  remains UUIDv4 by design (§3) — a reader should not expect ID version
  uniformity across the two layers.
