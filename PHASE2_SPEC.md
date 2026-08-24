# Phase 2 Spec: Sessions, Runs, Projects & Execution History

Reference document only — no implementation code. Compiled by reading all 26 files in
`src/voscus/db/migrations/`, `src/voscus/routes/lifecycle.py`, `src/voscus/routes/approvals.py`,
`src/voscus/routes/support.py`, every file in `src/voscus/db/` and `src/voscus/approvals/`, and
the domain-model layer (`src/voscus/domain_model/session.py`, `run.py`, `action.py`, `enums.py`).

> **This was compiled when the manifest ended at migration 026.** Migrations 027
> and later changed some of what §1 describes; the statements known to have gone
> stale are corrected inline below. For the *current* Phase 2 lifecycle contract
> — Session and Run creation states, actor immutability, Project provisioning,
> and Phase 1 compatibility — `docs/phase2-scope.md` is authoritative. Do not
> infer historical migration behavior from prose here.

---

## 1. What already exists

Phase 1's remediation work (migration 026, `lifecycle.py`) laid partial groundwork for
Sessions/Runs. This section is the exact, current state — table-by-table, column-by-column.

### 1.1 Table: `sessions`

Created in migration `006_domain_model_core.sql`; extended in
`026_api_session_run_lifecycle.sql`, then **rebuilt** in
`027_session_status_vocabulary.sql`.

> **Corrected.** This section originally said the table was extended "additive
> only, never rebuilt". Migration 027 rebuilds `sessions` (`voscus:atomic:rebuild`),
> widening the status CHECK and adding `failure_code`, `failure_summary`, and
> `summary`. The table below reflects the live shape.

| Column | Type | Constraints | From migration |
|---|---|---|---|
| `session_id` | TEXT | NOT NULL, PRIMARY KEY | 006 |
| `schema_version` | TEXT | NOT NULL, DEFAULT `'1.0'` | 006 |
| `project_id` | TEXT | NOT NULL, FK → `projects(project_id)` | 006 |
| `external_session_id` | TEXT | nullable | 006 |
| `actor_json` | TEXT | NOT NULL (full `ActorRef` JSON blob) | 006 |
| `source` | TEXT | NOT NULL | 006 |
| `status` | TEXT | NOT NULL, DEFAULT `'active'`, CHECK `status IN ('pending','active','completed','failed','cancelled','expired')` | 006, widened by 027 |
| `started_at` | TEXT | NOT NULL | 006 |
| `ended_at` | TEXT | nullable | 006 |
| `failure_code` | TEXT | nullable | 027 |
| `failure_summary` | TEXT | nullable | 027 |
| `summary` | TEXT | nullable | 027 |
| `metadata_json` | TEXT | NOT NULL, DEFAULT `'{}'` | 006 |
| `created_at` | TEXT | NOT NULL, DEFAULT `CURRENT_TIMESTAMP` | 006 |
| `owner_agent_id` | TEXT | nullable | 026 |
| `project_scope` | TEXT | nullable | 026 |
| `create_idempotency_key` | TEXT | nullable | 026 |
| `create_fingerprint` | TEXT | nullable | 026 |
| `completion_idempotency_key` | TEXT | nullable | 026 |
| `completion_fingerprint` | TEXT | nullable | 026 |

Indexes: `idx_sessions_project_id`, `idx_sessions_status` (006); `uq_api_sessions_create_key`
UNIQUE `(owner_agent_id, project_scope, create_idempotency_key)` WHERE `owner_agent_id IS NOT NULL`;
`uq_api_sessions_completion_key` UNIQUE `(owner_agent_id, project_scope, completion_idempotency_key)`
WHERE `completion_idempotency_key IS NOT NULL`; `idx_api_sessions_owner
(owner_agent_id, project_scope, session_id)` (all 026).

Triggers: `sessions_project_is_immutable` (033); `sessions_actor_is_immutable`
(037).

Runtime facts this table does not show, all normative in `docs/phase2-scope.md`:

- Phase 2 creates every Session `active`. `pending` is legal in the CHECK and is
  **retained as a reserved compatibility value that no Phase 2 writer produces**.
- `actor_json` is written once and never updated. Since migration 037 that is
  enforced by a trigger, not only by the absence of a code path.

**Important asymmetry**: the `Session` domain-model dataclass (`domain_model/session.py`) does
**not** have `owner_agent_id`/`project_scope`/idempotency-key fields. Those 026 columns are
written/read directly via raw SQL in `lifecycle_service.py`, bypassing `Session.to_dict()`/
`from_dict()` entirely. `domain_store.insert_session()`/`load_session()` only touch the 006-era
columns.

### 1.2 Table: `runs`

Created in migration 006; extended (additive) in 026.

| Column | Type | Constraints | From migration |
|---|---|---|---|
| `run_id` | TEXT | NOT NULL, PRIMARY KEY | 006 |
| `schema_version` | TEXT | NOT NULL, DEFAULT `'1.0'` | 006 |
| `project_id` | TEXT | NOT NULL, FK → `projects(project_id)` | 006 |
| `session_id` | TEXT | NOT NULL, FK → `sessions(session_id)` | 006 |
| `external_run_id` | TEXT | nullable | 006 |
| `run_type` | TEXT | NOT NULL | 006 |
| `status` | TEXT | NOT NULL, DEFAULT `'pending'`, CHECK `status IN ('pending','running','succeeded','failed','cancelled','timed_out')` | 006 |
| `initiated_by` | TEXT | NOT NULL | 006 |
| `started_at` | TEXT | nullable | 006 |
| `completed_at` | TEXT | nullable | 006 |
| `failure_code` | TEXT | nullable | 006 |
| `failure_summary` | TEXT | nullable | 006 |
| `parent_run_id` | TEXT | nullable, FK → `runs(run_id)` | 006 |
| `retry_of_run_id` | TEXT | nullable, FK → `runs(run_id)` | 006 |
| `sequence_number` | INTEGER | nullable | 006 |
| `metadata_json` | TEXT | NOT NULL, DEFAULT `'{}'` | 006 |
| `created_at` | TEXT | NOT NULL, DEFAULT `CURRENT_TIMESTAMP` | 006 |
| `updated_at` | TEXT | NOT NULL, DEFAULT `CURRENT_TIMESTAMP` | 006 |
| `owner_agent_id` | TEXT | nullable | 026 |
| `project_scope` | TEXT | nullable | 026 |
| `objective` | TEXT | nullable | 026 |
| `summary` | TEXT | nullable | 026 |
| `create_idempotency_key` | TEXT | nullable | 026 |
| `create_fingerprint` | TEXT | nullable | 026 |
| `completion_idempotency_key` | TEXT | nullable | 026 |
| `completion_fingerprint` | TEXT | nullable | 026 |

Indexes: `idx_runs_project_id`, `idx_runs_session_id`, `idx_runs_status`,
`idx_runs_parent_run_id` (006); `uq_api_runs_create_key`, `uq_api_runs_completion_key`,
`idx_api_runs_owner` (026, same shape as the `sessions` equivalents).

Same asymmetry as `sessions`: `Run` (`domain_model/run.py`) has no `owner_agent_id`/
`project_scope`/`objective`/`summary`/idempotency fields. `objective`/`summary` are returned
out-of-band as extra tuple elements from `lifecycle_service.get_run()`/`complete_run()`, not as
`Run` fields.

### 1.3 Table: `projects` — already exists

Created in migration 006. Never altered since.

| Column | Type | Constraints |
|---|---|---|
| `project_id` | TEXT | NOT NULL, PRIMARY KEY |
| `schema_version` | TEXT | NOT NULL, DEFAULT `'1.0'` |
| `name` | TEXT | NOT NULL |
| `description` | TEXT | nullable |
| `status` | TEXT | NOT NULL, DEFAULT `'active'`, CHECK `status IN ('active','archived')` |
| `default_policy_id` | TEXT | nullable |
| `default_policy_version` | TEXT | nullable |
| `settings_json` | TEXT | NOT NULL, DEFAULT `'{}'` |
| `metadata_json` | TEXT | NOT NULL, DEFAULT `'{}'` |
| `created_at` | TEXT | NOT NULL, DEFAULT `CURRENT_TIMESTAMP` |
| `updated_at` | TEXT | NOT NULL, DEFAULT `CURRENT_TIMESTAMP` |
| `created_by` | TEXT | nullable |

Index: `idx_projects_status`. Referenced by FK from `sessions`, `runs`, `escalations`,
`executions`, `api_project_scopes`. `domain_store.load_project()` reconstructs a `Project`
object from this table. **No HTTP route exists for it yet** — see §2.

### 1.4 Table: `api_project_scopes` — new in 026

The mechanism `lifecycle_service.py` uses to map an agent's caller-supplied `project_scope`
string (the `X-Voscus-Project-ID` header) to a real `project_id`, lazily creating a `projects`
row the first time an agent uses a given scope string.

| Column | Type | Constraints |
|---|---|---|
| `agent_id` | TEXT | NOT NULL, part of composite PK |
| `project_scope` | TEXT | NOT NULL, part of composite PK |
| `project_id` | TEXT | NOT NULL, UNIQUE, FK → `projects(project_id)` |
| `created_at` | TEXT | NOT NULL, DEFAULT `CURRENT_TIMESTAMP` |

`PRIMARY KEY (agent_id, project_scope)`.

### 1.5 Table: `actions`

Created in migration 001; extended (additive) in 006. Unchanged since.

| Column | Type | Constraints | From migration |
|---|---|---|---|
| `action_id` | TEXT | NOT NULL, PRIMARY KEY | 001 |
| `timestamp` | TEXT | NOT NULL | 001 |
| `agent_id` | TEXT | NOT NULL | 001 |
| `action_type` | TEXT | NOT NULL | 001 |
| `target_system` | TEXT | NOT NULL | 001 |
| `target_resource` | TEXT | NOT NULL | 001 |
| `payload_json` | TEXT | NOT NULL | 001 |
| `created_at` | TEXT | NOT NULL, DEFAULT `CURRENT_TIMESTAMP` | 001 |
| `project_id` | TEXT | nullable | 006 |
| `session_id` | TEXT | nullable | 006 |
| `run_id` | TEXT | nullable | 006 |
| `schema_version` | TEXT | NOT NULL, DEFAULT `'0.2.0'` | 006 |

Indexes: `idx_actions_agent_id`, `idx_actions_timestamp`, `idx_actions_action_type`,
`idx_actions_target_system`, `idx_actions_created_at` (001); `idx_actions_project_id`,
`idx_actions_session_id`, `idx_actions_run_id` (006).

**Already has `project_id`, `session_id`, `run_id` — no `parent_action_id` or `initiated_by`
column.** This row is intentionally a compact/lossy record; the full canonical `Action` envelope
(context, permissions, reversibility) is reconstructed by `domain_store.load_canonical_action()`
from `actions` + the `action_recorded` audit-log event's `metadata_json.action`, not from this
table alone. `domain_store.link_action_hierarchy(conn, action_id, *, project_id, session_id,
run_id)` is the existing function that back-fills these three FK columns onto an already-inserted
action; `link_decision_hierarchy` does the symmetric thing for `decisions`.

### 1.6 Table: `escalations` (the approval envelope)

Created 001, column set widened via full rebuild in 007 and again in 018 (SQLite can't `ALTER`
a `CHECK` constraint, so each widening recreates the table). Current full column list:

| Column | Type | Constraints | From migration |
|---|---|---|---|
| `escalation_id` | TEXT | NOT NULL, PRIMARY KEY | 001 |
| `schema_version` | TEXT | NOT NULL, DEFAULT `'1.0'` | 007 |
| `decision_id` | TEXT | NOT NULL, FK → `decisions(decision_id)` | 001 |
| `project_id` | TEXT | nullable, FK → `projects(project_id)` | 007 |
| `role` | TEXT | NOT NULL | 001 |
| `urgency` | TEXT | NOT NULL, CHECK `IN ('low','medium','high','critical')` | 001 |
| `status` | TEXT | NOT NULL, DEFAULT `'pending'`, CHECK `IN ('pending','approved','rejected','expired','cancelled')` | 001 (widened 007) |
| `reviewer` | TEXT | nullable | 007 |
| `review_outcome` | TEXT | nullable, CHECK `IS NULL OR IN ('approved','rejected')` | 007 |
| `reason` | TEXT | nullable | 007 |
| `expires_at` | TEXT | nullable | 007 |
| `created_at` | TEXT | NOT NULL, DEFAULT `CURRENT_TIMESTAMP` | 001 |
| `resolved_at` | TEXT | nullable | 001 |
| `identity_source` | TEXT | nullable, CHECK `IS NULL OR IN ('api_authenticated','api_self_asserted','api_shared_credential','cli_self_asserted')` | 018 |
| `conditions_json` | TEXT | nullable | 018 |
| `policy_version` | TEXT | nullable | 018 |
| `authorization_consumed_at` | TEXT | nullable | 018 |
| `authorization_capability_id` | TEXT | nullable | 018 |
| `authorization_execution_id` | TEXT | nullable, FK → `executions(execution_id)` | 018 |
| `authorization_superseded_at` | TEXT | nullable | 018 |
| `authorization_superseded_reason` | TEXT | nullable | 018 |

Note `review_outcome` never stores `'cancelled'` — cancellation is a `status`, not a
`review_outcome` (the CHECK constraint enforces this).

### 1.7 Table: `executions`

Created migration 008; extended (additive) in 025.

Key columns beyond the obvious (`execution_id`, `action_id`, `decision_id`, `approval_id`,
`project_id`, `session_id`, `run_id`, `status`, `executor_type`, `executor_id`): `request_id`,
`request_fingerprint`, `idempotency_key`, `retry_of_execution_id`, `attempt_number`, full
timestamp set (`started_at`/`authorized_at`/`completed_at`/`timed_out_at`/`unknown_at`/
`cancelled_at`), `result_summary`/`result_reference`/`failure_code`/`failure_summary`,
`observed_effects_json`, `metadata_json`. Migration 025 added `lease_owner`,
`lease_expires_at`, `heartbeat_at`, `fencing_token`, `execution_deadline_at`.
`status` CHECK: `('pending','authorized','executing','succeeded','failed','cancelled',
'timed_out','unknown')`.

### 1.8 Tables that do NOT exist

Confirmed absent (no `CREATE TABLE` in any of the 26 migrations, zero references anywhere in
`src/`):
- `action_relationships`
- `session_metrics`

(A Python module `domain_model/relationships.py` exists but only computes a 3-valued
`AuthorizationDisposition` from a decision outcome — unrelated to action-to-action
relationships. It does not back any table.)

### 1.9 Existing HTTP routes

**`src/voscus/routes/lifecycle.py`** (blueprint `lifecycle_blueprint`, registered when
`service_role in {"all", "workspace_executor"}`, no URL prefix — mounted at root):

| Method | Path | Function |
|---|---|---|
| `POST` | `/sessions` | `start_session` |
| `GET` | `/sessions/<session_id>` | `get_session` |
| `PATCH` | `/sessions/<session_id>` | `complete_session` |
| `POST` | `/sessions/<session_id>/runs` | `start_run` |
| `GET` | `/runs/<run_id>` | `get_run` |
| `PATCH` | `/runs/<run_id>` | `complete_run` |

**`src/voscus/routes/approvals.py`** (blueprint `approvals_blueprint`, registered when
`service_role in {"all", "provider_gateway"}`):

| Method | Path | Function |
|---|---|---|
| `GET` | `/approvals` | `list_approvals_route` |
| `GET` | `/approvals/<approval_id>` | `get_approval_route` |
| `POST` | `/approvals/<approval_id>/approve` | `approve_route` |
| `POST` | `/approvals/<approval_id>/reject` | `reject_route` |
| `POST` | `/approvals/<approval_id>/cancel` | `cancel_route` |

No `/projects` route exists anywhere. No session-list, run-list-by-session, session-actions, or
session-timeline route exists.

---

## 2. What Phase 2 needs to add (delta only)

### 2.1 New table: `projects`

**Not needed — already exists.** See §1.3. Reuse it; do not create a second projects table or
rename this one. If Phase 2 needs a `POST /projects`/`GET /projects` HTTP surface, it's a new
route file over the existing table + `domain_store.load_project()`, not a schema change (unless
new columns are required beyond what's listed in §1.3).

### 2.2 `actions` table changes needed

Already has `project_id`, `session_id`, `run_id` (migration 006). **Missing**:
- `parent_action_id` — no such column exists today.
- `initiated_by` — no such column exists today (the closest existing concept is `agent_id`,
  which is the actor, not necessarily "what initiated this," e.g. for actions spawned by a run
  vs. directly by an agent).

A new migration (027+) would `ALTER TABLE actions ADD COLUMN parent_action_id TEXT` and
`ADD COLUMN initiated_by TEXT`, following the established additive-only pattern for this table
(never rebuilt since 001).

### 2.3 New table: `action_relationships`

Does not exist. Per the request: `(id, source_action_id, target_action_id, relationship_type,
metadata, created_at)`, with relationship types `PARENT_OF`, `RETRY_OF`, `REPLACES`,
`DEPENDS_ON`, `DELEGATED_TO`, `GENERATED_BY`, `CONSUMES_OUTPUT_OF`.

Design note for whoever builds this: every other enumerated-status column in this schema
(`sessions.status`, `runs.status`, `escalations.status`, `executions.status`) is enforced via a
SQL `CHECK (... IN (...))` constraint, and the widening-requires-full-rebuild lesson was learned
twice already (escalations rebuilt in both 007 and 018). Pick the relationship-type vocabulary
carefully before shipping, or use a lookup table instead of an inline CHECK, since SQLite can't
`ALTER` a CHECK constraint later.

### 2.4 New table: `session_metrics`

Does not exist. Per the request: `(id, session_id, files_read, files_modified, files_deleted,
commands_executed, tests_passed, tests_failed, approvals_requested, approvals_rejected,
final_result, updated_at)`.

Note there is no existing precedent in this codebase for a denormalized/rollup metrics table —
every other table here is either a canonical entity (sessions/runs/actions) or an append-only
ledger (audit_log, executions). Whoever implements this should decide whether `session_metrics`
is maintained incrementally (updated on every relevant action/execution/approval event) or
computed on read from `actions`/`executions`/`escalations` and just cached here — that's a real
design decision this spec deliberately leaves open, not an oversight.

### 2.5 Missing routes

None of these exist today:
- `POST /projects`, `GET /projects`, `GET /projects/{id}`
- `POST /sessions/{id}/complete` — note: today, ending a session is `PATCH /sessions/{id}` with
  body `{"status": "ended"}` (see §1.9/§3), not a dedicated `/complete` sub-route. Phase 2 should
  decide whether to keep the existing `PATCH` + status-body convention or introduce dedicated
  verb sub-routes — these are two different conventions and picking one deliberately (rather than
  having both) matters for consistency.
- `POST /sessions/{id}/cancel` — same consideration; `SessionStatus` has no `CANCELLED` value
  today (`ACTIVE`, `ENDED`, `EXPIRED` only — see §3.4), so "cancel" isn't currently a valid
  session status at all. This needs either a new `SessionStatus.CANCELLED` enum member + CHECK
  constraint widening (full table rebuild, per the `escalations` precedent), or a decision to
  represent cancellation as `ended` with a metadata flag instead.
- `GET /sessions/{id}/actions`
- `GET /sessions/{id}/timeline`
- `GET /sessions/{id}/runs` (only `POST /sessions/{id}/runs` exists; there is no list endpoint)

### 2.6 Missing CLI commands

None of these exist in `src/voscus/cli.py` today: `projects list`, `sessions list`,
`sessions show`, `sessions watch`, `sessions replay`, `runs list`. (The existing `voscus
approvals ...` CLI subcommands are the closest precedent for how an authenticated CLI surface
should be structured — see §3.1.)

---

## 3. Conventions to follow

Extracted directly from `lifecycle.py`, `approvals.py`, and `routes/support.py`.

### 3.1 Authentication — two different schemes, chosen deliberately per actor type

There are **two distinct auth schemes** in this codebase, and Phase 2 needs to pick the right
one per route rather than defaulting to one everywhere:

- **Agent auth** (`check_agent_api_key()`, `routes/support.py:216`) — used by `lifecycle.py` for
  all session/run routes, since agents own their own sessions/runs. Accepts either
  `Authorization: Bearer <key>` or `X-Voscus-API-Key: <key>` (conflicting values across both →
  `400 conflicting_auth`; malformed Bearer scheme → `401 invalid_auth_scheme`; absent → `401
  missing_api_key`; unrecognized key → `403 invalid_api_key`). Constant-time comparison against
  every configured key (no early break, to prevent timing attacks). Returns an
  `AuthenticatedPrincipal(kind="agent", id=<agent_id>)`.
- **Admin/operator auth** (`authorize_admin()` + `require_admin_principal()`,
  `routes/support.py:239,279`) — used by `approvals.py` for all approval routes, since approval
  resolution is a human/operator action, not an agent action. Requires header
  `X-Voscus-Admin-Key`. Supports per-operator keys (`VOSCUS_OPERATOR_KEYS`, returning
  `AuthenticatedPrincipal(kind="admin", id=<operator_id>)`) plus one legacy shared fallback
  key (`VOSCUS_ADMIN_KEY`, returning `id="shared:legacy-admin"` — explicitly marked as shared,
  non-individual provenance, and approvals.py checks for this `"shared:"` prefix to stamp
  `identity_source="api_shared_credential"` instead of `"api_authenticated"`).

Decide per Phase 2 route: `/projects`, `/sessions`, `/runs` are agent-owned resources → agent
auth, following `lifecycle.py`'s existing pattern exactly. Anything operator-facing (if Phase 2
adds any) should follow `approvals.py`'s admin pattern instead.

### 3.2 Project scoping

`lifecycle.py` reads an optional `X-Voscus-Project-ID` header per request (`request.headers.get
("X-Voscus-Project-ID")`) and passes it through `normalize_project_scope()`
(`db/operation_ledger.py`), which maps an absent/blank header to a `DEFAULT_PROJECT_SCOPE`
sentinel and rejects caller-supplied values that collide with reserved internal namespaces
(raising `ReservedScopeError` → `400 invalid_project_scope`). The resulting scope string is
combined with the authenticated `agent_id` to resolve (lazily creating if needed) a real
`project_id` via the `api_project_scopes` table. Every read/write in `lifecycle.py` is scoped by
`(agent_id, project_scope)` — cross-agent or cross-project access to a real session/run returns
a **404**, not 403, and the response body never echoes the requested ID back
(`test_agent_and_project_ownership_are_non_disclosing` in `test_lifecycle_routes.py` — see §3.6).

### 3.3 Response envelope shape — flat body + `request_id`, no wrapper

Neither file uses a `{"data": ...}` envelope. Both return a **flat JSON object** with the
resource's own fields plus a `request_id` key stamped at the top level.

Example — `POST /sessions` success (`lifecycle.py:_session_body`):
```json
{
  "session_id": "...",
  "agent_name": "codex",
  "status": "active",
  "started_at": "2026-...",
  "completed_at": null,
  "metadata": {"repo": "x"},
  "request_id": "..."
}
```

Example — `GET /approvals` (list; the one place a wrapper key IS used, because it's a
collection):
```json
{
  "approvals": [ { "approval_id": "...", "status": "pending", "...": "..." } ],
  "next_cursor": "base64-opaque-or-null",
  "request_id": "..."
}
```

List responses use `{"<resource_plural>": [...], "request_id": ...}`, with a `next_cursor`
sibling key for pagination when applicable (see §3.3.1). Single-resource responses (GET/POST/
PATCH on one ID) are flat with no wrapper key.

**3.3.1 Pagination** (from `approvals.py`'s list route — the only paginated route in either
file): opaque cursor = base64 of `"<created_at>|<id>"`, decoded via `_decode_cursor` (returns
`None` on any malformed input → `400 invalid_request`). `limit` query param, default 50, bounded
`1..1000`, non-integer or out-of-range → `400 invalid_request`. Ordering is newest-first,
tie-broken by ID.

### 3.4 Error handling pattern

Every error body has the shape `{"error": {"code": "...", "message": "..."}, "request_id":
"..."}` (`routes/support.py:error_response` + `inject_request_id`/`request_id_error`). Both
files map service-layer exceptions to HTTP status via an explicit if/elif chain (not a lookup
table in these two files — contrast with `routes/executions.py`, which uses a
`_SERVICE_ERROR_MAP` tuple; either style is acceptable, but be consistent within one new file).

`lifecycle.py`'s mapping (`_error()`, line 128):

| Exception | Status | Code |
|---|---|---|
| `LifecycleNotFoundError` | 404 | `lifecycle_not_found` |
| `LifecycleConflictError` | 409 | `idempotency_conflict` |
| `LifecycleTransitionError` | 409 | `invalid_lifecycle_transition` |
| `_BadRequest` (local) | 400 | `invalid_request` |
| `DomainModelError` / `ValueError` | 400 | `invalid_request` |
| anything else (DB unavailable, etc.) | 503 | `lifecycle_persistence_unavailable` |

`approvals.py`'s mapping (`_resolve()`, line 225 + route bodies):

| Exception | Status | Code |
|---|---|---|
| `ApprovalNotFoundError` | 404 | `approval_not_found` |
| `ApprovalExpiredError` | 409 | `approval_expired` |
| `ApprovalAlreadyResolvedError`, same outcome | 200 (idempotent replay) | — |
| `ApprovalAlreadyResolvedError`, different outcome | 409 | `approval_already_resolved` |
| `ApprovalValidationError` | 400 | `invalid_request` |
| `DatabaseError` / `sqlite3.Error` | 500 | `internal_error` |
| missing/invalid admin key | 401 / 403 | `missing_admin_key` / `invalid_admin_key` |

Both files also reject any top-level request field outside an explicit allowlist with `400
invalid_request` — never silently ignore unknown fields (`lifecycle.py`'s `_load()` checks
`set(data) - allowed`; `approvals.py`'s `_resolve()` checks `set(data) -
_RESOLVE_BODY_FIELDS`). `approvals.py` goes further: an accepted-but-unenforceable field
(`conditions`) is explicitly **rejected**, not silently dropped — "Voscus cannot evaluate
conditions, and an accepted-but-ignored approval condition is a silent security downgrade."
Apply the same principle to any new Phase 2 field Voscus can't actually act on.

### 3.5 Idempotency

`lifecycle.py` **requires** an `Idempotency-Key` header (called the "operation key" internally)
on every mutating route (`POST`/`PATCH`) — absent or invalid (empty, >256 chars, non-ASCII,
non-printable) → `400`. A repeated key with matching parameters replays the original response
(200 instead of 201, per `created` flag from `service.start_session()`); a repeated key with
*different* parameters → `409 idempotency_conflict`
(`LifecycleConflictError`). This is enforced by real DB uniqueness constraints
(`uq_api_sessions_create_key`, `uq_api_runs_create_key`, and the `_completion_key` equivalents
for terminal-state transitions) plus a stored `create_fingerprint`/`completion_fingerprint` to
detect a same-key-different-payload conflict.

`approvals.py` does **not** use the `Idempotency-Key` header at all for its own conflict
detection — instead, resolution idempotency is achieved by comparing the *requested* outcome
against the already-resolved outcome (`ApprovalAlreadyResolvedError.status == outcome` → replay
as 200; different → 409). No idempotency key table is involved for approvals.

Pick `lifecycle.py`'s pattern (real `Idempotency-Key` header + fingerprint comparison + DB
uniqueness constraint) for any new mutating Phase 2 route that creates a resource (e.g.
`POST /projects`), since that's the stronger, more general mechanism and matches what
`sessions`/`runs` already do.

### 3.6 Audit event logging — a real gap to know about

`domain_store.insert_session()` and `insert_run()` do **not** call `append_audit_event()` —
confirmed by direct grep; session/run creation and completion write no `audit_log` rows. This is
different from every other governed surface in this codebase (actions, decisions, executions,
and especially approvals — `resolve_approval()` writes a hash-chained `escalation_resolved`
audit event inside the same transaction as the status change, per `db/store.py`). **If Phase 2
wants sessions/runs/action-relationships to be part of the tamper-evident audit trail (which the
Phase 2 exit criteria — "what caused each major action" — implies), that's new work, not
something to assume already happens.** The approval-resolution pattern (`db/store.py`'s
`resolve_escalation()`, called from `db/service.py`'s `resolve_approval()`) is the concrete model
to follow: one DB transaction, one `append_audit_event()` call with `event_type=...`, hash-chain
fields (`previous_hash`/`entry_hash`) computed via `db/audit_hash.py`, and a follow-up
cross-verification read confirming what was written matches what was requested before returning
success.

### 3.7 Test structure — representative files

**`tests/test_lifecycle_routes.py`** (248 lines) — pattern: a local `LifecycleConfig(Config)`
subclass with `TESTING = True`, `VOSCUS_AGENT_KEYS = {...}`, `VOSCUS_DB_PATH = ":memory:"`;
a `_app()` helper calling `create_app(LifecycleConfig)`; a `_headers(key=..., operation_key=...,
project=...)` helper building the three-header set (`X-Voscus-API-Key`, `Idempotency-Key`,
`X-Voscus-Project-ID`). Tests drive the full Flask test client (`app.test_client()`) end-to-end
— e.g. `test_session_and_run_lifecycle_is_persisted_and_replay_safe` walks create-session →
replay (asserts same ID, 200 not 201) → create-run → complete-run → replay-complete (asserts
identical `completed_at`) → end-session → re-fetch. `test_agent_and_project_ownership_are_non_
disclosing` is the concurrency/isolation-style test worth copying for any new Phase 2 resource.

**`tests/test_approvals_route.py`** (408 lines) — pattern: imports a shared `tests/
approvals_support.py` (`ADMIN_KEY`, `make_app()`, `headers()`, `seed()` helpers — build this kind
of shared support module for Phase 2 routes too, rather than duplicating app/header setup per
test file). Structured in clearly-commented sections (`# --- Auth ---`, `# --- Listing ---`,
`# --- Retrieval ---`, etc.) with one test per behavior — auth-required checks first, then
happy-path, then filtering/pagination edge cases, then conflict/expiry edge cases. Uses real
end-to-end flows (a real `AgentRuntime` + `FilesystemRuntimeConnector` in some tests) rather than
mocking the service layer.
