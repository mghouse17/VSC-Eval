# Database

## Overview

Voscus Phase 0 uses an embedded SQLite database as its persistence layer for
governance events. The store records normalized actions, final decisions,
escalation records, and an append-only audit trail.

---

## Connection and Initialization

### Opening a connection

```python
from voscus.db import connect_db, initialize_db

conn = connect_db("voscus.db")   # or connect_db(":memory:") for tests
initialize_db(conn)
```

`connect_db` sets `PRAGMA foreign_keys = ON` on every connection. Foreign key
enforcement is connection-level in SQLite and is lost on reconnect; always use
`connect_db` rather than calling `sqlite3.connect` directly.

`initialize_db` runs the migration files in `src/voscus/db/migrations/` in
lexicographic order (`001_`, `002_`, `003_`, …). Each migration whose version
already appears in the `schema_migrations` table is **skipped** (a per-version
check), and the SQL bodies additionally use `IF NOT EXISTS` / `INSERT OR
IGNORE` as defense in depth. So `initialize_db` is safe to call on any database
state — fresh, partially migrated, or fully up to date — and re-running it never
duplicates migration records.

### Transaction ownership

**All store functions execute DML without committing.** Transaction ownership
belongs entirely to the caller. Use `with conn:` to wrap multi-step atomic flows:

```python
with conn:
    action_id = record_action(conn, action)
    decision_id = record_decision(conn, action_id, result, explanation)
    esc_id = create_escalation(conn, decision_id, role="admin", urgency="high")
    append_audit_event(
        conn,
        action_id=action_id,
        event_type="escalation_created",
        actor_type="system",
        actor_id="voscus-core",
    )
```

This single transaction model prevents confusion between caller-owned and
internally-owned transactions and makes flows composable.

---

## Route Integration — `/decisions` Persistence

`/decisions` persists every evaluation result atomically before returning a response, via
`DatabaseService.persist_evaluation()`. All writes share one `with self._conn:` transaction:

- `record_action` + `action_recorded` audit event
- `record_decision` + `decision_recorded` audit event
- `create_escalation` + `escalation_created` audit event (only when decision == ESCALATE)

Either all succeed and commit, or none do. The route returns 500 `persistence_error` if any
write fails. **A 200 response guarantees the decision is durable.**

### Architectural invariant

`persist_evaluation()` is the only transaction boundary for evaluation persistence.
No route — and no other service method — may call `record_action`, `record_decision`,
`create_escalation`, or `append_audit_event` directly to persist evaluation results.

Any new persistence workflow must either:
1. Call `persist_evaluation()`, or
2. Introduce its own named atomic persistence API with an equivalent docstring invariant.

Direct composition of low-level store primitives outside a named atomic method is prohibited.
This prevents future contributors from accidentally reintroducing partial-write regressions.

### Phase 0 persistence limitations

- **Single-writer, single-worker required** — One SQLite connection per Flask process, no
  connection pooling. `connect_db` does not set `check_same_thread=False`. Running multiple
  Gunicorn workers (`--workers > 1`) or enabling threaded SQLite access is currently
  unsupported and may cause inconsistent policy state or database access errors. Run Gunicorn
  with `--workers 1` and no `--threads`. `create_app()` raises `RuntimeError` if
  `VOSCUS_WORKERS` is not exactly `1` (zero or negative also fail), preventing both
  over-scaled and misconfigured deployments.
- **No DB-level audit immutability** — `audit_log` append-only guarantee is API-enforced only.
  Database trigger enforcement is planned for Phase 1.
- **No encryption-at-rest** at the application layer.
- **No multi-worker reload consistency** — policy reloads on one worker are not visible to
  others; single-worker required.
- **Future work** — Evaluate SQLite WAL mode and a connection-per-request architecture before
  enabling multi-worker deployments. WAL mode allows concurrent readers with a single writer,
  which may support limited parallelism without full connection pooling. A connection-per-request
  pattern would use `@app.teardown_appcontext` for cleanup (not appropriate for Phase 0's
  single long-lived connection, where it would prematurely close the connection after the
  first request).

---

## Schema Overview

### Relationship diagram

```
schema_migrations          (standalone migration tracker — not part of domain schema)

actions (action_id)
  └─< decisions (action_id FK)
        └─< escalations (decision_id FK)

audit_log ──> actions      (action_id, NOT NULL FK)
         ──> decisions     (decision_id, nullable FK)
         ──> escalations   (escalation_id, nullable FK)
```

### `decisions` vs `audit_log` — intentional overlap

`decisions` is the **authoritative live record** of each governance decision.
It stores the final verdict, risk scores, blast radius, and triggered rules for
a given action, and is the source of truth for querying current decision state.

`audit_log` is the **immutable event trail** — a chronological history of every
governance event. Both tables can store the same risk/blast/rule fields; this is
intentional. Decisions are queryable by state; the audit log is the historical
record that should never be mutated.

A single `action_id` may link to **multiple decision rows** (re-evaluation,
policy updates, manual overrides). This is by design.

---

## Tables

### `schema_migrations`

Tracks which migration files have been applied. Not part of the domain schema;
its canonical definition lives in `migrations/001_initial.sql`.

| Column | Type | Notes |
|---|---|---|
| `version` | TEXT PK | Migration filename stem, e.g. `"001_initial"` |
| `applied_at` | TEXT | SQLite `CURRENT_TIMESTAMP` (UTC, no timezone designator) |

### `actions`

Immutable record of each governance-evaluated action. One row per action.

| Column | Type | Notes |
|---|---|---|
| `action_id` | TEXT PK | `str(action.id)`. Provenance: **server-assigned** at the agent ingress (`/decisions`, `/evaluate`, CLI — an agent-supplied `id` is ignored); **connector-derived deterministic** (`uuid5`) on the connector path (webhook idempotency). |
| `timestamp` | TEXT | `action.timestamp.isoformat()` — the **agent-declared** time (advisory); ISO 8601 UTC |
| `agent_id` | TEXT | |
| `action_type` | TEXT | Enum value: `code_write`, `config_change`, etc. |
| `target_system` | TEXT | |
| `target_resource` | TEXT | |
| `payload_json` | TEXT | `_dumps(action.to_dict()["payload"])` |
| `created_at` | TEXT | SQLite `CURRENT_TIMESTAMP` — the **trusted server ingestion time** |

### `decisions`

Decision outcome for a governance evaluation. Multiple rows may reference the
same `action_id`.

| Column | Type | Notes |
|---|---|---|
| `decision_id` | TEXT PK | `str(uuid4())` generated by store |
| `action_id` | TEXT FK→actions | |
| `decision` | TEXT | Enum value: `ALLOW`, `WARN`, `ESCALATE`, `BLOCK` |
| `triggered_rules_json` | TEXT | JSON array of rule ID strings |
| `risk_scores_json` | TEXT | `_dumps(risk_scores.to_dict())` |
| `blast_radius_json` | TEXT | `_dumps(blast_radius.to_dict())` |
| `explanation_json` | TEXT | `_dumps(explanation.to_dict())` or NULL |
| `policy_version` | TEXT | Policy content version from `DecisionResult.policy_version`; `"unknown"` for rows written before migration 004 |
| `created_at` | TEXT | SQLite `CURRENT_TIMESTAMP` |

**`Explanation` contract:** `record_decision` calls `explanation.to_dict()`. Any
refactor of the `Explanation` class must preserve that method or persistence will
break silently.

### `escalations`

Human review requests linked to decisions. Status lifecycle: `pending` →
`approved` | `rejected` | `cancelled`.

| Column | Type | Notes |
|---|---|---|
| `escalation_id` | TEXT PK | `str(uuid4())` generated by store |
| `decision_id` | TEXT FK→decisions | |
| `role` | TEXT | Free-form governance role name |
| `urgency` | TEXT | CHECK: `low`, `medium`, `high`, `critical` |
| `status` | TEXT | CHECK: `pending`, `approved`, `rejected`, `cancelled` |
| `created_at` | TEXT | SQLite `CURRENT_TIMESTAMP` |
| `resolved_at` | TEXT | `datetime.now(timezone.utc).isoformat()` when resolved |

Double-resolve protection: `resolve_escalation` uses
`UPDATE … WHERE status = 'pending'` and raises `DatabaseError` if `rowcount == 0`.

### `audit_log`

Append-only chronological event trail for all governance activity.

| Column | Type | Notes |
|---|---|---|
| `audit_id` | TEXT PK | `str(uuid4())` generated by store |
| `action_id` | TEXT FK→actions | nullable (NULL for system events like `policy_reloaded`) |
| `decision_id` | TEXT FK→decisions | nullable |
| `escalation_id` | TEXT FK→escalations | nullable |
| `event_type` | TEXT | CHECK: see allowed values below |
| `actor_type` | TEXT | CHECK: `agent`, `human`, `system`, `admin` |
| `actor_id` | TEXT | |
| `decision` | TEXT | nullable |
| `triggered_rules_json` | TEXT | nullable JSON |
| `risk_scores_json` | TEXT | nullable JSON |
| `blast_radius_json` | TEXT | nullable JSON |
| `human_review_json` | TEXT | nullable JSON — see shape below |
| `metadata_json` | TEXT | nullable JSON |
| `previous_hash` | TEXT | SHA-256 hash of preceding row's `entry_hash`; `"GENESIS"` for the first hashed row; NULL for pre-migration rows |
| `entry_hash` | TEXT | SHA-256 hash of this row's canonical fields concatenated with `previous_hash`; NULL for pre-migration rows |
| `created_at` | TEXT | Python-generated UTC timestamp (`%Y-%m-%d %H:%M:%S`) |

**Allowed `event_type` values:**
`action_recorded`, `decision_recorded`, `escalation_created`, `escalation_resolved`,
`policy_reloaded`, `human_review_recorded`, and (widened by migration
`009_audit_execution_events.sql`) the execution lifecycle events
`execution_recorded`, `execution_transitioned`, `execution_transition_rejected`,
`execution_reconciliation_attempted`.

**`human_review` expected shape** (documented, not structurally enforced):

```json
{
  "reviewer": "alice",
  "decision": "approved",
  "notes": "Reviewed and approved after manual check.",
  "timestamp": "2026-06-12T15:10:43+00:00"
}
```

### `executions`

Canonical execution attempts — the record of trying to carry out an authorized
Action. Added by migration `008_executions.sql` (Phase 1; the table predates the
HTTP surface). `ExecutionService` (`src/voscus/db/execution_service.py`) is the
**sole writer**; the execution routes (`src/voscus/routes/executions.py`) and
`voscus executions get` never issue raw execution SQL. Every status change is a
compare-and-swap (`UPDATE ... WHERE execution_id = ? AND status = ?`) committed
atomically with its audit event.

| Column | Type | Notes |
|---|---|---|
| `execution_id` | TEXT PK | UUIDv7 string |
| `schema_version` | TEXT | DEFAULT `'1.0'` |
| `action_id` | TEXT NOT NULL FK→actions | the executed action (ownership is derived from `actions.agent_id`) |
| `decision_id` | TEXT NOT NULL FK→decisions | authorizing decision |
| `approval_id` | TEXT FK→escalations | nullable; required only for an ESCALATE decision |
| `project_id` | TEXT FK→projects | nullable |
| `session_id` | TEXT FK→sessions | nullable |
| `run_id` | TEXT FK→runs | nullable |
| `status` | TEXT | DEFAULT `'pending'`; CHECK: `pending`, `authorized`, `executing`, `succeeded`, `failed`, `cancelled`, `timed_out`, `unknown` |
| `executor_type` | TEXT NOT NULL | e.g. `claude_code`, `connector` |
| `executor_id` | TEXT NOT NULL | executor-supplied binding |
| `request_id` | TEXT NOT NULL | traceability only (never an idempotency key) |
| `request_fingerprint` | TEXT NOT NULL | server-computed; backs idempotency dedup |
| `idempotency_key` | TEXT | physically nullable for legacy rows; required and non-blank for every new row |
| `retry_of_execution_id` | TEXT FK→executions | nullable; retry lineage (self-reference) |
| `attempt_number` | INTEGER | DEFAULT 1; CHECK `>= 1` |
| `authorized_at` / `started_at` / `completed_at` | TEXT | nullable lifecycle timestamps (ISO 8601 UTC) |
| `timed_out_at` / `unknown_at` / `cancelled_at` | TEXT | nullable lifecycle timestamps |
| `last_reconciliation_attempt_at` | TEXT | nullable; stamped on each reconcile |
| `result_summary` / `result_reference` | TEXT | nullable; success outcome |
| `failure_code` / `failure_summary` | TEXT | nullable; failure outcome |
| `cancellation_reason` | TEXT | nullable |
| `observed_effects_json` | TEXT | nullable JSON |
| `metadata_json` | TEXT | DEFAULT `'{}'`; caller metadata (≤ 16 KiB, enforced by the domain model) |
| `created_at` | TEXT | DEFAULT `CURRENT_TIMESTAMP` — trusted server ingestion time |

**Foreign keys:** `action_id`→actions, `decision_id`→decisions,
`approval_id`→escalations, `project_id`→projects, `session_id`→sessions,
`run_id`→runs, `retry_of_execution_id`→executions (self).

**Idempotency uniqueness** is scoped to `(project_id, idempotency_key)` via the
partial-unique index `idx_executions_project_idempotency_key ON
(COALESCE(project_id, ''), idempotency_key) WHERE idempotency_key IS NOT NULL` —
`project_id` is COALESCE'd to `''` because SQLite treats NULLs as distinct in a
UNIQUE index. Migration 029 retains historical NULL-key rows for compatibility,
but `executions_require_idempotency_key` rejects every new NULL or blank key.
The same migration adds one-root-per-Decision and one-child-per-retry-parent
partial-unique indexes so different keys cannot fork a logical attempt.

**Single-use authorization (migration 030).** An Approval is a single-use
execution authorization, not a reusable permit: it may authorize at most one
Execution. The service consumes the approval and applies `PENDING -> AUTHORIZED`
in one transaction; migration `030_single_use_execution_authorization.sql` is the
defense underneath it and adds four triggers:

| Trigger | Guards |
|---|---|
| `executions_escalate_authorization_requires_consumed_approval_insert` | inserting a row already `authorized`/`executing` |
| `executions_escalate_authorization_requires_consumed_approval_update` | *entering* `authorized` or `executing` |
| `executions_binding_is_immutable_after_pending` | rewriting `action_id`/`decision_id`/`approval_id` after `PENDING` |
| `escalations_consumed_authorization_is_immutable` | any change to a consumed approval row |

The first two require the Execution's Approval to name that Execution
(`authorization_execution_id`) with `authorization_consumed_at` set. **ESCALATE
is derived from `decisions.decision`, never from the presence of `approval_id`** —
keying on the column would be a proxy an `UPDATE ... SET approval_id = NULL`
could satisfy. They cover `executing` as well as `authorized` so a direct
`PENDING -> EXECUTING` update cannot slip past, and they fire only when the
status actually changes, so lease claims, heartbeats, and reconciliation
timestamps on an already-running row are unaffected.

The fourth freezes a consumed approval outright rather than pinning only
`authorization_execution_id`, because clearing `authorization_consumed_at` first
and then re-pointing the row is otherwise the obvious bypass. Nothing legitimate
writes a consumed row: `resolve_approval` and `expire_escalation_if_due` both
require `status = 'pending'` (a consumed approval is `approved`), and
`supersede_approval` skips consumed rows explicitly.

**Migration precondition.** 030 refuses to apply while any **live** ESCALATE
Execution (`authorized` or `executing`) lacks that binding — the pre-030 HTTP
path could authorize one without recording a consumption, and such a row can
still lease, start, and dispatch. The assertion aborts inside the transaction, so
the runner rolls back and records no schema version. Resolve or cancel those
Executions before upgrading; deciding which approval each one actually spent is
an operator's call, not a migration's. Terminal Executions cannot act again and
are retained untouched.

**Audit events.** Execution lifecycle events are appended to `audit_log`
(`event_type` widened by migration `009_audit_execution_events.sql`):
`execution_recorded`, `execution_transitioned`, `execution_transition_rejected`,
`execution_reconciliation_attempted` — same append-only hash chain as every other event.

---

## Indexes

| Index | Table | Column(s) |
|---|---|---|
| `idx_actions_agent_id` | actions | agent_id |
| `idx_actions_timestamp` | actions | timestamp |
| `idx_actions_action_type` | actions | action_type |
| `idx_actions_target_system` | actions | target_system |
| `idx_actions_created_at` | actions | created_at |
| `idx_decisions_action_id` | decisions | action_id |
| `idx_decisions_decision` | decisions | decision |
| `idx_decisions_created_at` | decisions | created_at |
| `idx_escalations_decision_id` | escalations | decision_id |
| `idx_escalations_status` | escalations | status |
| `idx_escalations_urgency` | escalations | urgency |
| `idx_escalations_created_at` | escalations | created_at |
| `idx_audit_action_id` | audit_log | action_id |
| `idx_audit_decision_id` | audit_log | decision_id |
| `idx_audit_event_type` | audit_log | event_type |
| `idx_audit_actor_id` | audit_log | actor_id |
| `idx_audit_created_at` | audit_log | created_at |
| `idx_executions_action_id` | executions | action_id |
| `idx_executions_decision_id` | executions | decision_id |
| `idx_executions_approval_id` | executions | approval_id |
| `idx_executions_project_id` | executions | project_id |
| `idx_executions_status` | executions | status |
| `idx_executions_run_id` | executions | run_id |
| `idx_executions_request_id` | executions | request_id |
| `idx_executions_retry_of` | executions | retry_of_execution_id |
| `idx_executions_project_idempotency_key` | executions | `COALESCE(project_id,'')`, idempotency_key (partial UNIQUE) |
| `idx_executions_one_root_per_decision` | executions | decision_id where retry parent is NULL (partial UNIQUE) |
| `idx_executions_one_child_per_retry` | executions | retry_of_execution_id where non-NULL (partial UNIQUE) |

### Read-model indexes (migration 042)

Added for the Chunk C scoped list queries. `NORM(c)` below abbreviates
`strftime('%Y-%m-%d %H:%M:%f', c)` — the shared constant
`voscus.db.listing.NORMALIZED_INSTANT`.

**Column order is not "filters first".** Keyset pagination scales only because
the index supplies the `ORDER BY`; if it does not, SQLite sorts the whole scoped
result to return one page and the cost grows with the data rather than the page.
An **optional** equality column placed *between* the scope columns and the sort
expression breaks exactly that — a query that omits it can no longer use the
index for ordering. So the order is:

> columns that are **always** present → normalized sort expression → tiebreak id
> → **optional** equality columns (which still narrow the scan as covering-index
> residuals, without a table lookup).

Each entry was verified with `EXPLAIN QUERY PLAN`; the tests assert the **absence
of a sort step**, not merely that the index is named — an index can be chosen for
an equality filter while SQLite still sorts separately, which is precisely the
defect this ordering avoids.

`GET /sessions` (migration **043**) is where the "filters first" instinct was
measured and rejected. The newest-open-Run pick filters on a **set** of statuses
and orders within each Session, and an equality column placed before the sort
expression splits the index into one ordered run per matching value — the first
draft of `idx_runs_session_active` reported
`USE TEMP B-TREE FOR LAST 2 TERMS OF ORDER BY` for exactly that reason. With
`status` trailing the ordering columns the plan is a plain index search. The
guard behind `409 session_has_open_executions` was measured too: all three of
its branches already resolve through existing indexes
(`idx_runs_session_id`, `idx_actions_session_id`,
`idx_executions_session_id`/`_action_id`), so a candidate
`executions (session_id, status)` index was **not** shipped — an index no plan
chooses is dead weight every INSERT pays for. `idx_runs_session_id` is kept
despite now being a prefix: the guard queries `runs` by `session_id` with no
agent dimension. `tests/test_session_summary_query_plans.py` and
`tests/test_migration_043_session_summary_indexes.py` trace the emitted
statements and assert the absence of the sort step.

`GET /projects` explicitly uses `idx_projects_created` so an optional `status`
filter cannot tempt SQLite into choosing `idx_projects_status` and adding a
temporary sort. Its three derived child counts are correlated index-only
lookups over the existing `idx_sessions_project_id`, `idx_runs_project_id`, and
`idx_actions_project_id` indexes (SQLite may instead choose a compatible
covering composite index). `tests/test_projects_query_plans.py` traces and
EXPLAINs the repository's actual emitted statements, requires no temporary
B-tree for Project order, and rejects child-table scans without pinning one
particular covering child index.

| Index | Table | Column(s) | Serves |
|---|---|---|---|
| `idx_decisions_session_id` | decisions | session_id | `session_id` has been an unindexed linkage column since migration 033, so deriving a Session's activity full-scanned this table |
| `idx_executions_session_id` | executions | session_id | same defect, same table role |
| `idx_projects_created` | projects | `NORM(created_at)`, project_id, status | operator Project list, oldest first. Ordering-first because `GET /projects` applies no default state filter |
| `idx_sessions_agent_scoped_started` | sessions | project_id, owner_agent_id, `NORM(started_at)`, session_id, status | agent-owned Session list; both ownership dimensions are always present |
| `idx_sessions_project_scoped_started` | sessions | project_id, `NORM(started_at)`, session_id, status, owner_agent_id | operator Session list across agents. **Not** a redundant prefix of the row above — `owner_agent_id` sits second there, so an operator query that does not constrain it cannot use that index for ordering |
| `idx_runs_agent_scoped_created` | runs | project_id, owner_agent_id, `NORM(created_at)` DESC, run_id DESC, session_id, status | "my runs" and "my runs in this session" share one index |
| `idx_runs_project_scoped_created` | runs | project_id, `NORM(created_at)` DESC, run_id DESC, session_id, status | operator Run list, optionally narrowed to one Session |
| `idx_actions_run_scoped_created` | actions | project_id, run_id, `NORM(created_at)` DESC, action_id DESC, session_id | Actions within one Run — the timeline-shaped read, where `run_id` is always present and so belongs before the sort |
| `idx_actions_project_scoped_created` | actions | project_id, `NORM(created_at)` DESC, action_id DESC, agent_id, action_type | Actions across a Project, with agent and type residual |
| `idx_decisions_action_outcome_risk` | decisions | action_id, decision, guarded risk band (expression) | the `EXISTS` subquery behind the `decision` / `risk_level` filters. No sort expression: the subquery tests existence and never orders |
| `idx_executions_scoped_status` | executions | project_id, run_id, status | scoped Execution composition |
| `idx_escalations_status_created` | escalations | status, `NORM(created_at)` DESC, escalation_id DESC | `GET /approvals`. **Status first, against the rule above, deliberately** — the route defaults to `status=pending`, so the filter is near-always present *and* highly selective. Ordering-first would walk every resolved approval to fill one page of pending ones. Documented cost: an explicit cross-status listing sorts, bounded by the page limit |
| `idx_action_relationships_project_child` | action_relationships | project_id, relationship_type, to_action_id | Project-scoped parent lookup. Migration 035's indexes are single-column, so neither serves a scoped lookup without a second probe |
| `idx_runs_session_active` (**043**) | runs | session_id, owner_agent_id, `NORM(created_at)` DESC, run_id DESC, status | the per-Session Run questions `GET /sessions` asks for every row of a page: the caller's Run counts and the newest open Run. `status` trails the ordering columns — see below |
| `idx_action_relationships_project_parent` | action_relationships | project_id, relationship_type, from_action_id | Project-scoped children lookup |

**Sort keys are ordered by a normalized expression, never by the raw column.**
Stored timestamps carry two shapes — ISO-8601 with an offset, and the
space-separated `'YYYY-MM-DD HH:MM:SS'` written by `DEFAULT CURRENT_TIMESTAMP`.
Indexing the raw column would order them by punctuation (`' '` is `0x20`, `'T'`
is `0x54`), so a space-form 14:00 would sort before an ISO 13:00. **No claim is
made that a plain text timestamp index gives chronological order across
formats**; only the normalized expression does.

**Expression indexes are matched structurally by SQLite.** A one-character
difference between the DDL in `042_query_indexes.sql` and the SQL a repository
emits means the index is silently never used and the query degrades to a full
scan, with no error. `tests/test_migration_042_query_indexes.py` asserts the
migration text contains `NORMALIZED_INSTANT` and `RISK_BAND_EXPR` verbatim; that
test is the only thing standing between the two.

**The risk-band expression is a nested `CASE`, not a conjunction.** A raw
`json_extract` index **fails to build** on a table containing malformed JSON —
`json_extract` raises rather than returning NULL — which would abort the
migration on exactly the databases that most need care. A flat
`json_valid(...) AND json_type(...)` guard is also unsafe, because SQLite does
not guarantee `AND` evaluation order; `CASE` is documented as lazy.

**Cost.** Roughly a dozen indexes over tables whose write paths are single-row
governed mutations, so write amplification is small and bounded. The reads they
serve are the ones a UI issues per page.

---

## JSON Serialization Convention

All JSON columns are written using:

```python
json.dumps(obj, sort_keys=True, separators=(",", ":"))
```

- `sort_keys=True` — keys are alphabetically ordered for deterministic output
- `separators=(",", ":")` — no whitespace; compact representation

Domain objects serialize via their `to_dict()` methods. Never bypass `_dumps`
when writing to JSON columns.

---

## Migration Approach

Migration files live in `src/voscus/db/migrations/`. `initialize_db` applies
them in lexicographic filename order using `sorted(glob("*.sql"))`.

**Naming convention:** `NNN_description.sql` — e.g. `001_initial.sql`,
`002_add_retention.sql`. The `NNN_` prefix guarantees correct application order.

Each migration:
- Uses `CREATE TABLE IF NOT EXISTS` and `CREATE INDEX IF NOT EXISTS` for idempotency
- Inserts `INSERT OR IGNORE INTO schema_migrations (version) VALUES ('NNN_name')`
  to record that it has been applied

Applied migrations are tracked in `schema_migrations`. `initialize_db` checks
`schema_migrations` before executing each file and skips any version already
recorded. Running `initialize_db` multiple times on an already-initialized database
is safe.

**Active migrations:**

| File | Purpose | Idempotency |
|---|---|---|
| `001_initial.sql` | Create all tables and indexes | `IF NOT EXISTS` throughout |
| `002_audit_triggers.sql` | Append-only triggers on `audit_log` | `IF NOT EXISTS` |
| `003_escalate_rename.sql` | Backfill `"REQUIRE_APPROVAL"` → `"ESCALATE"` in `decisions` | `UPDATE … WHERE decision = 'REQUIRE_APPROVAL'` — no-op when already migrated |
| `004_policy_version.sql` | Add `policy_version TEXT NOT NULL DEFAULT 'unknown'` to `decisions` | Protected at Python layer — `initialize_db` skips if version already in `schema_migrations` |
| `005_audit_hash_chain.sql` | Add `previous_hash` / `entry_hash` columns; make `action_id` nullable; recreate all 5 indexes and 2 append-only triggers (table recreation required — SQLite cannot `ALTER COLUMN`) | Table recreation with `INSERT OR IGNORE` copy |

### Upgrading past migration 031 — project-key collisions

Migration 031 makes the caller-supplied project scope a **globally unique**
`project_key`. The pre-031 namespace was agent-relative, so one scope could
legitimately map to several Projects:

```
agent_A + "production"  ->  project UUID A
agent_B + "production"  ->  project UUID B
```

031 refuses to run while any such collision exists, rather than picking a
winner by row order. **Expect this on `__default__`**: every agent that ever
ran without the project header got its own auto-created Project under that
sentinel, so any deployment with two or more agents collides immediately.

Before upgrading:

```bash
python scripts/check_project_key_collisions.py --db /path/to/voscus.db
```

It exits non-zero when work is needed and prints, per colliding key, every
candidate Project's id, name, creator, creation time, granted agents, and
bound-record counts. Keep the Project with real history; give the others a
different key or retire them. There is no safe automatic resolution — any
generated key changes what existing callers must send.

### Upgrading past migration 033 — historical partial hierarchy links

The released Phase 1 API accepted `session_id` without `run_id`. Migration 033
deliberately does not guess how to repair those rows: inventing a Run creates
governance history, while silently discarding the Session link destroys it.
Before upgrading, inventory both authoritative tables:

```sql
SELECT 'action' AS kind, action_id AS record_id,
       project_id, session_id, run_id
FROM actions
WHERE (project_id IS NULL) + (session_id IS NULL) + (run_id IS NULL) NOT IN (0, 3)
UNION ALL
SELECT 'decision', decision_id, project_id, session_id, run_id
FROM decisions
WHERE (project_id IS NULL) + (session_id IS NULL) + (run_id IS NULL) NOT IN (0, 3);
```

Take a database backup and resolve every returned Action/Decision pair as one
operator decision:

- if the operation belonged to a real existing Run under that Session, set the
  same validated `(project_id, session_id, run_id)` triple on both rows;
- if it was genuinely standalone, clear all three columns on both rows and
  retain the inventory/export as the migration decision record.

Never synthesize a Run merely to satisfy the constraint. Re-run the inventory,
then verify the chosen Run belongs to the chosen Session and Project before
starting the application. Migration 033 fails closed until the inventory is
empty. Valid Phase 1 Project, Session, Run, Action, Decision, Approval,
Execution, and audit records are covered from the released migration-030
boundary by `tests/test_phase1_migration_compatibility.py`.

### Erratum: migration 006's `schema_version` comment

Migration 006's header comment states that `schema_version` on
"actions/decisions" defaults to `'0.2.0'`. Its own SQL sets **`actions` to
`'0.2.0'` and `decisions` to `'1.0'`**, and the SQL is authoritative. The two
columns belong to different versioning axes — the Phase 0 engine payload
contract and the canonical domain-model contract respectively — and are never
comparable (docs/phase2-scope.md 10.8).

The comment is deliberately left in place: an applied historical migration is
the wrong artifact to edit for prose.

**No rollback support in Phase 0.** Migrations are append-only; schema changes
require new migration files.

---

## Append-Only Audit Principle

The audit log is append-only **through the Voscus store API**:
- No `update_audit_event` or `delete_audit_event` function exists in the store module
- The only public write path is `append_audit_event`
- Internal events (escalation creation, escalation resolution) are written via a
  private `_insert_audit_event` helper, not directly by callers

**Database-enforced via SQL triggers** — `BEFORE UPDATE` and `BEFORE DELETE` triggers
on `audit_log` (installed by `migrations/002_audit_triggers.sql`, recreated by
`005_audit_hash_chain.sql`) raise `sqlite3.OperationalError` on any mutation attempt.

**Hash-chain layer** — every new row carries a SHA-256 `entry_hash` over its canonical
fields; tampering is detectable by `verify_audit_chain()`. See the
[Audit Hash Chain](#audit-hash-chain) section.

**Tamper-evident, not tamper-proof.** An attacker with full database file replacement
access could reconstruct a valid chain from scratch. Without external anchoring
(e.g., periodic publication of the chain-tip hash to an independent log), the
integrity guarantee is limited to detecting ad-hoc row mutations, not wholesale
database replacement.

---

## Error Handling

| Error | When |
|---|---|
| `DatabaseError` (subclass of `ValueError`) | Application validation: wrong types, invalid enum values, non-serializable metadata |
| `sqlite3.IntegrityError` | DB constraint violations: duplicate PK, FK violations, CHECK failures |

`DatabaseError` is never raised for SQLite constraint violations — those propagate
as `sqlite3.IntegrityError` directly to the caller.

---

## Audit Trail Lifecycle

Every write operation emits a corresponding audit event within the same transaction.
The primary row (action/decision/escalation) and the audit event are atomic — both committed
or both rolled back.

### Event types

| Event type | Emitted by | Layer | Actor |
|---|---|---|---|
| `action_recorded` | `log_action` | Service | `agent` / `action.agent_id` |
| `decision_recorded` | `log_decision` | Service | `system` / `"voscus"` |
| `escalation_created` | `create_escalation` (auto) | Store | `system` / `"voscus"` |
| `escalation_resolved` | `resolve_escalation` (auto) | Store | `human` / `human_id` |
| `human_review_recorded` | `approve_action` / `reject_action` | Service | `human` / `human_id` |
| `policy_reloaded` | caller via `append_audit_event` | Any | caller-supplied |

### Dual-event pattern for approvals

Approving or rejecting an escalation emits **two distinct audit rows** in the same transaction:

| Event | Layer | Meaning |
|---|---|---|
| `escalation_resolved` | store (`resolve_escalation`) | State machine transition: `pending` → `approved` / `rejected` |
| `human_review_recorded` | service (`approve_action` / `reject_action`) | Reviewer intent: who decided, what, why, and when |

Both rows are intentional. `escalation_resolved` tracks the state change; `human_review_recorded`
captures the human actor with full attribution (including `reviewed_at` timestamp).
Do not collapse them into a single row.

### `human_review_recorded` event shape

`human_review_json` contains:
```json
{
  "audit_schema_version": "1.0",
  "human_id": "alice",
  "decision": "approved",
  "feedback": "Reviewed and approved",
  "reviewed_at": "2026-06-12T15:10:43+00:00"
}
```

`reviewed_at` provides an explicit reviewer timestamp answering WHO/WHAT/WHEN/WHY.

### Audit event versioning

`metadata_json` and `human_review_json` carry `"audit_schema_version": "1.0"`.
Consumers should check this field before parsing shape-sensitive fields. When the shape
changes in a future version, increment the version string and document the migration.

### `log_review` helper

`log_review(decision_id, human_id, decision, feedback=None)` is a convenience wrapper:

- `decision` must be `"approved"` or `"rejected"` — raises `DatabaseError` otherwise
- `human_id` must be a non-empty string — raises `DatabaseError` otherwise
- `feedback` must be a string or `None` — raises `DatabaseError` otherwise
- Returns `True` if a pending escalation was found and resolved; `False` otherwise
- Internally delegates to `approve_action` or `reject_action`

### Append-only immutability

Three independent layers enforce immutability, each covering a different threat surface:

1. **Python API layer** — no `update_audit_event` or `delete_audit_event` function exists in the store module.

2. **SQL trigger layer** — `migrations/002_audit_triggers.sql` (recreated by `005_audit_hash_chain.sql`) installs two `BEFORE UPDATE / BEFORE DELETE` triggers:

```sql
CREATE TRIGGER prevent_audit_log_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;

CREATE TRIGGER prevent_audit_log_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
```

Trigger violations raise `sqlite3.OperationalError`. Both triggers are active on all connections that call `initialize_db`.

3. **Hash-chain layer** — every row carries a SHA-256 `entry_hash` covering its canonical fields. Any modification to a committed row breaks the chain and is detected by `verify_audit_chain()`. See [Audit Hash Chain](#audit-hash-chain) below.

### `append_audit_event` — serialization ownership

`append_audit_event` is the single serialization boundary for all audit JSON columns.
Pass raw Python objects (dicts, lists); the function serializes internally using `dumps_json`
from `voscus.db.serialization`. Never pre-serialize values before passing them.

```python
# Correct:
append_audit_event(conn, ..., triggered_rules=["rule-1"], risk_scores=scores_dict)

# Wrong — double-encodes:
append_audit_event(conn, ..., triggered_rules=json.dumps(["rule-1"]))
```

### Audit trail limitations

- No retention policy — `audit_log` grows unbounded
- No external audit sink — events are stored locally in SQLite only
- JSON fields are stored as deterministic strings, not parsed on read
- No encryption-at-rest at the application layer

---

## Audit Hash Chain

**Hash Protocol Version: 1**

Every `audit_log` row inserted after migration 005 carries a SHA-256 hash chain linking it to the previous row. Tampering with any committed row breaks the chain, making silent modification detectable.

### Formula

```
entry_hash = sha256((canonical_row_json + previous_hash).encode("utf-8")).hexdigest()
```

`previous_hash` is concatenated externally, not embedded inside `canonical_row_json` (avoids circularity). The genesis sentinel for the first hashed row is the string literal `"GENESIS"`.

### Canonical fields

The canonical representation is a `json.dumps` with `sort_keys=True, separators=(",", ":")` of exactly these 14 fields, in this order:

```
audit_id, action_id, decision_id, escalation_id, event_type,
actor_type, actor_id, decision, triggered_rules_json, risk_scores_json,
blast_radius_json, human_review_json, metadata_json, created_at
```

**This field list is immutable.** Adding, removing, or reordering fields is a protocol change requiring a new protocol version and a migration. `entry_hash` and `previous_hash` are NOT included (they are external to the canonical representation).

`created_at` is generated in Python (`datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")`) before the INSERT so the timestamp is included in the hash. It matches SQLite's `CURRENT_TIMESTAMP` format.

### Chain ordering

Rows are ordered by `rowid` — SQLite's auto-assigned insertion integer, strictly monotonic within a connection. `rowid` is used instead of `audit_id` (UUID, random within the same second) or `created_at` (non-unique). Repository invariant: chain order equals physical insertion order. A future non-SQLite backend may replace `rowid` with an explicit sequence column.

### Legacy rows

Rows copied by migration 005 from the pre-hash-chain schema have `entry_hash = NULL` and `previous_hash = NULL`. `verify_audit_chain` skips these rows (Option A — treat as pre-migration legacy records). Cryptographic integrity is provable only for rows inserted after migration 005.

### Verification API

```python
from voscus.db import DatabaseService

result = svc.verify_audit_chain()
# result.valid: bool — True if all hashed rows form a valid chain
# result.checked_count: int — number of hashed rows verified (legacy NULL rows excluded)
# result.first_failure_audit_id: str | None — audit_id of the first broken row
# result.failure_reason: str | None — "previous_hash_mismatch" | "entry_hash_mismatch"
```

`verify_audit_chain` is exposed on `DatabaseService` and also importable from `voscus.db` directly.

---

## DatabaseService

`DatabaseService` is a higher-level API over the store primitives. It owns transaction
boundaries for all write operations and adds read operations that the store layer does not expose.

### Construction

```python
from voscus.db import connect_db, initialize_db, DatabaseService

conn = connect_db("voscus.db")
initialize_db(conn)
svc = DatabaseService(conn)
```

### Method reference

| Method | Returns | Description |
|---|---|---|
| `log_action(action)` | `str` (action_id) | Persist a governance action |
| `log_decision(action_id, decision_result, explanation=None)` | `str` (decision_id) | Persist a decision |
| `log_escalation(decision_id, role, urgency)` | `str` (escalation_id) | Persist a pending escalation; auto-emits `escalation_created` audit event |
| `log_policy_reloaded(policy_name, old_policy_version, new_policy_version)` | `str` (audit_id) | Append a `policy_reloaded` audit event; `action_id=None` (system event) |
| `verify_audit_chain()` | `AuditChainVerificationResult` | Run a full hash-chain verification pass; skips legacy NULL-hash rows |
| `get_pending_approvals()` | `list[dict]` | All escalations with `status='pending'`, ordered by `created_at ASC, escalation_id ASC` |
| `approve_action(decision_id, human_id, feedback=None)` | `bool` | Resolve the pending escalation as approved; `False` if none found |
| `reject_action(decision_id, human_id, feedback=None)` | `bool` | Resolve the pending escalation as rejected; `False` if none found |
| `get_audit_trail(filters=None)` | `list[dict]` | Query audit_log with optional filters |

### Approval and rejection flow

`approve_action` / `reject_action` look up the escalation by `decision_id` where
`status = 'pending'`. If found, they call `resolve_escalation` and return `True`.
If no pending escalation exists (already resolved or wrong decision_id), they return `False`.

`resolve_escalation` internally uses `UPDATE … WHERE escalation_id = ? AND status = 'pending'`
and verifies `cursor.rowcount`. Concurrent resolution attempts are safely rejected once the
escalation leaves the pending state.

#### `actor_id` derivation

Human approval workflows emit an `escalation_resolved` audit event whose `actor_id` is
derived from `human_review["reviewer"]`. `DatabaseService` populates `reviewer` using the
supplied `human_id`. To attribute an audit event to a specific human, pass a non-empty
`human_id`.

### `human_id` validation

`human_id` must be a non-empty string (after `.strip()`). An empty or whitespace-only value
raises `DatabaseError` before any database write occurs.

### Audit trail filtering

`get_audit_trail` accepts an optional `filters` dict with any combination of:

| Key | Type | Notes |
|---|---|---|
| `action_id` | str | Filter by action |
| `decision_id` | str | Filter by decision |
| `escalation_id` | str | Filter by escalation |
| `event_type` | str | Filter by event type |
| `actor_id` | str | Filter by actor |
| `limit` | int | Positive integer; truncates result set |

Unknown filter keys raise `DatabaseError` immediately. `limit` must be a positive `int`;
`bool` values are rejected (Python's `bool` is a subclass of `int`).

Results are ordered `created_at ASC, audit_id ASC`. Secondary ordering by `audit_id` (UUID)
exists solely to ensure deterministic test behavior when timestamps collide.

### Transaction ownership

| Method | Transaction |
|---|---|
| `log_action` | `with self._conn:` |
| `log_decision` | `with self._conn:` |
| `log_escalation` | `with self._conn:` (INSERT + auto audit INSERT) |
| `log_policy_reloaded` | `with self._conn:` |
| `verify_audit_chain` | None (read-only) |
| `get_pending_approvals` | None (read-only) |
| `approve_action` | `with self._conn:` (SELECT + UPDATE + audit INSERT) |
| `reject_action` | `with self._conn:` (SELECT + UPDATE + audit INSERT) |
| `get_audit_trail` | None (read-only) |

### Error policy

Matches the store convention:

| Error | When |
|---|---|
| `DatabaseError` | Validation: empty `human_id`, unknown filter key, invalid `limit` |
| `sqlite3.IntegrityError` | Constraint violations (FK, PK, CHECK) — propagate raw from store |

---

## Current Limitations

- **SQLite only** — no distributed or server-side database
- **No ORM** — raw `sqlite3` module; schema changes require manual migration files
- **No automatic retention policy** — `audit_log` grows unbounded
- **No encryption-at-rest** at the application layer
- **Hash chain covers post-migration rows only** — rows copied by migration 005 have NULL hashes; cryptographic integrity is provable only for rows inserted after migration 005
- **Single-writer** — no connection pooling; `check_same_thread` uses the SQLite
  default (`True`). Setting it to `False` would be required for any multi-threaded
  or multi-worker use, which is unsupported in Phase 0.
- **Caller-owned transactions** — callers must use `with conn:` for atomicity;
  store functions do not commit
