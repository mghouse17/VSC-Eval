# Voscus Phase 2 — Scope, Contracts, and Entry Gate

Status: **normative**. This document is the authoritative reference for the
Phase 2 boundary questions: what a Session and Run mean at runtime, who owns
records created through each surface, which store is authoritative for which
fact, and what Phase 2 deliberately does not build.

Where this document and `docs/domain-model.md` disagree about **runtime
behavior**, this document wins and `domain-model.md` is corrected in the same
change. `domain-model.md` remains authoritative for the frozen
`schema_version 1.0` field definitions themselves.

---

## 1. Entry gate — Phase 1 sign-off

Phase 2 depends on Phase 1 emitting durable Action, Decision, Approval,
Execution, and audit identifiers. That precondition is **met** and recorded
here rather than re-litigated.

| Artifact | Reference |
|---|---|
| Merged Phase 1 commit | `51bcb42d75db59610ce0ecea184aba81e02ddd53` (PR #14, 2026-08-20), HEAD of `master` |
| Required checks | CI run **32391319996, attempt 1** — `lint-test-build`, `docker-containment`, `phase1-release-evidence`, all successful |
| Release-image signing | Run **32391408511, attempt 2** — `Sign Phase 1 release images`, successful, same SHA |

The two runs are distinct workflows. The containment and release-evidence
proof lives in `32391319996`; `32391408511` signs the images built from the
same commit. Cite the correct one when referencing evidence.

The substantive proof behind those checks is
`docs/phase1-enforcement-contract.md` §6, which demonstrates one complete
brokered mutation live under Docker — `Action` → `Decision(ESCALATE)` →
`Approval(approved)` → `Execution(succeeded)` → audit, with exactly one
Execution bound to that Approval — and §7, which hashes every enforcement
source and fails closed on a missing one.

---

## 2. Hierarchy

```
project -> session -> run -> action -> decision -> execution
```

Cardinality, the enforcement mechanism for each edge, and the ERD live in
`docs/domain-model.md` §5–§6 and are not restated here. Phase 2 adds no new
level to this hierarchy.

---

## 3. Agents per session

**One Session has exactly one actor, and that actor is immutable.**

`Session.actor` is a single required `ActorRef`
(`src/voscus/domain_model/session.py`). No code path updates `actor_json`
after insertion: `LifecycleService.complete_session` writes only `status`,
`ended_at`, `failure_code`, `failure_summary`, and `summary`.

**Enforced structurally since migration 037.** Four layers, because the first
three all depend on nobody writing the wrong code:

| Layer | Guarantees |
|---|---|
| Frozen dataclass | no in-process caller can mutate a loaded `Session` |
| Service | `complete_session` names its columns; there is no generic update helper |
| API | `PATCH /sessions/{id}` allowlists `{status, summary}`; `actor` is a `400 invalid_request` |
| Trigger | `sessions_actor_is_immutable` — direct SQL cannot reassign a Session to another actor |

Until 037 the actor was the one identity invariant on `sessions` with no
DB-level guard, while its sibling `project_id` had carried one since 033. A
same-value write stays a permitted no-op, matching every other immutability
trigger in this schema (they all compare with `IS NOT`, so a transition to or
from NULL is covered too).

**Multi-agent sessions are deferred to Phase 6.** Until then, multiple agents
collaborating on one body of work operate through **separate Sessions under
the same Project**. The Project is the shared boundary; the Session is not.

`Session.actor` is **not** redesigned in Phase 2. `schema_version` is frozen
at `1.0`, so widening `actor` would require a third `sessions` table rebuild
(after migrations 026 and 027) to serve a requirement Phase 6 has not yet
specified. Deferral costs nothing today and avoids a speculative migration.

---

## 4. Run concurrency

Phase 2 supports **both** concurrent and sequential runs. This is existing
Phase 1 behavior; what follows is the contract that was missing, not a
change in behavior.

- **Multiple distinct Runs may be RUNNING concurrently within one Session.**
  `LifecycleService.start_run` gates only on the parent Session being
  `active`. It does not count, cap, or serialize sibling runs.
- **The reference production workflow executes its stages sequentially.**
  That is a property of that workflow, not a constraint the platform
  imposes. Do not infer a platform guarantee from it.
- **Independent operations inside a Run may be submitted concurrently.**
- **Identical idempotency keys collapse concurrent callers into one
  mutation.** Key claims serialize inside `immediate_transaction` before
  insertion, backed by the partial unique indexes
  `uq_api_sessions_create_key` and `uq_api_runs_create_key` (migration 026).
  A repeat of the same intent replays the canonical record; a contradictory
  request under the same key returns `409`. Proven by
  `test_concurrent_session_replay_creates_one_canonical_record`.

### Schema-reserved run fields

`sequence_number`, `parent_run_id`, and `retry_of_run_id` are
**schema-reserved and unpopulated**. No Phase 2 surface — API, SDK, CLI, or
guarded tool — accepts or writes them; `start_run` passes none of them and
hardcodes `run_type="agent_task"`.

When a future phase populates them, `sequence_number` will record creation
order **without serializing execution**, and `parent_run_id` will express
lineage **without implying a scheduling dependency**. Phase 2 asserts no
runtime behavior for either field. Treat any value found in these columns on
a Phase 2-era row as absent.

### Explicit non-goals for concurrency

**Voscus records and governs Runs; it does not serialize, schedule, prioritize,
or allocate execution slots between them.**

Scheduling limits, fairness, quotas, backpressure, and DAG orchestration are
**not** Phase 2 concerns. Nothing in this section should be read as a
commitment to bound concurrency.

Concretely, starting a sibling Run must not complete, fail, or pause an existing
Run, must not be refused because one is active, must not take a Session-level
execution lock, must not touch an existing Run's timestamps, and must not
introduce ordering or fairness semantics. The only requirements are that the
Session is active, the caller is authorized, the Run belongs to that
Session/Project, and normal idempotency rules are satisfied. Pinned by
`test_starting_a_sibling_run_leaves_the_existing_run_untouched`, which asserts
the earlier Run's row is byte-identical after two siblings start.

---

## 5. Ownership

This section is normative for all four surfaces. It consolidates rules
previously spread across `docs/api.md`, `docs/cli.md`, and route code.

### 5.1 API

Ownership is the pair (`owner_agent_id`, `project_id`) — the **resolved
durable identity**, never the caller-supplied key. The caller sends a
`project_key` in the `X-Voscus-Project-Key` header (or the deprecated
`X-Voscus-Project-ID` alias); the server resolves it through `project_keys`
and the agent's grant, then authorizes on the `project_id` that comes back.
Caller-supplied ids, ownership, timestamps, and lifecycle state are
**rejected, not ignored**.

The key still scopes the **idempotency namespace** —
`(owner_agent_id, project_scope, idempotency_key)` uniqueness is unchanged
from Phase 1. Keys scope keys; ids carry authority. See §10.6.

Reads are scoped to the same pair. A cross-agent or cross-project lookup
returns the same **non-disclosing 404** as a missing record — never a 403,
which would confirm existence. An unknown key and a key the agent holds no
grant for are likewise indistinguishable. Proven by
`test_agent_and_project_ownership_are_non_disclosing`,
`test_agent_reads_require_both_project_and_ownership`, and
`test_unknown_key_and_missing_grant_are_indistinguishable`.

### 5.2 SDK

**The SDK inherits API ownership exactly and adds no ownership semantics of
its own.** It is an HTTP client over the same routes; `project_key` passed to
an SDK method becomes the `X-Voscus-Project-Key` header and nothing more. An
SDK caller cannot reach a record an equivalent raw HTTP caller could not.
There is no client-side ownership cache, no local identity, and no
credential the API does not also see.

`project_id` remains accepted as a **deprecated alias** for `project_key` on
every resource method, and `ClientConfig.default_project_id` for
`default_project_key`. Passing both with different values raises rather than
silently choosing one. Note the alias is only for the *lookup key*:
`Approval.project_id` and `Execution.project_id` really are durable ids and
keep the name, while `RecoveryOperation.project_id` was renamed to
`project_key` because it never held one.

Projects themselves are **not** on the agent client. `VoscusOperatorClient`
carries the `projects` resource, because creation is operator-only.

### 5.3 CLI

`voscus evaluate` **creates no records at all** — no row in `actions`,
`decisions`, `escalations`, or `audit_log` (`docs/cli.md`). It therefore
originates nothing to own. For a durable, audited record, callers use
`POST /decisions`.

The remaining CLI subcommands (`approvals`, `audit`, `executions`) are
operator-credentialed reads and resolutions against the local database. They
are governed by the operator boundary in
`docs/phase1-enforcement-contract.md` §3, not by agent ownership.

### 5.4 Guarded tools

Guarded filesystem, shell, and Git operations may carry optional `session_id`
and `run_id`. When both are absent, the operation is unlinked and proceeds
exactly as in Phase 0 — linkage is never mandatory.

When present, the server resolves the hierarchy under the authenticated
identity via `LifecycleService.resolve_hierarchy(..., require_active=True)`:
ownership, project scope, and parent/child agreement are all verified, and a
terminal Session or Run is refused. Linkage is written in the same
transaction as the governed record, so a linked action cannot exist with a
dangling parent.

#### The linkage invariant

Optional linkage is a **legacy accommodation, not a weakening of the Phase 2
invariant.** The two cases are distinct and must not be conflated:

| Case | `session_id` | `run_id` | Result |
|---|---|---|---|
| Legacy / Phase 0-compatible operation | `NULL` | `NULL` | Allowed, unlinked |
| Phase 2 session-aware operation | **required** | **required** | Hierarchy enforced |

The invariant therefore reads: **every Action created within a Phase 2 Run
resolves to a Project, Session, and Run.** Legacy standalone Actions may
remain unlinked. Backward compatibility buys nothing if it also buys
unreconstructable workflows.

**A standalone Action is never auto-upgraded.** Nothing — not the routes, not
the migrations — synthesizes a Project, Session, or Run to put a legacy record
in. Fabricating a lifecycle would invent governance history that never happened
and would make the hierarchy assertions above vacuously true. Pinned by
`test_a_standalone_decision_creates_no_lifecycle_records` and, across the whole
migration chain, by `tests/test_phase1_migration_compatibility.py`.

> **Behavior change, now shipped.** A `session_id` without a `run_id` used to
> be accepted and linked the Action to the Session only. It is now
> **409 `incomplete_hierarchy`**, as is every other partial shape: once a
> caller declares itself session-aware it must name the Run. This is the one
> place Phase 2 tightens an already-accepted request shape.

#### Enforcement (migration 033)

Four layers, each answering what the others structurally cannot:

| Layer | Guarantees | Mechanism |
|---|---|---|
| CHECK | the hierarchy is completely absent or completely present | `actions` / `decisions` table constraint |
| Foreign keys | every referenced Project / Session / Run exists | three FKs per table |
| Triggers | those real rows belong to **one** tree, and linkage never changes once written | `BEFORE INSERT`/`UPDATE`, cross-table |
| Service | the caller gets a precise 409, not a raw SQLite error | `resolve_hierarchy`, the link primitives |

A CHECK alone accepts three invented UUIDs — correctly shaped, entirely
fictional. Foreign keys alone accept a real Session from Project A beside a
real Run from Session B — every reference valid, the membership a lie. Only
triggers can cross tables, because SQLite CHECK cannot subquery.

Session and Run parentage are trigger-enforced too. That was already true of
every code path; the triggers make it structural, so a future generic update
helper cannot quietly make the columns writable.

**Not applied to `executions`**, which legitimately carries project-only rows.

#### Errors

Lifecycle *state* and hierarchy *linkage* are separate invariants and
deliberately do **not** share a code:

| Code | HTTP | Meaning |
|---|---|---|
| `incomplete_hierarchy` | 409 | Some of Project/Session/Run present, others missing |
| `hierarchy_mismatch` | 409 | Complete ids supplied, but not one hierarchy |
| `hierarchy_reparenting_conflict` | 409 | An already-linked record would move |

Uniform across every route. Previously `/decisions` answered `400` for
run-only and `404` for a mismatch while the guarded and GitHub routes answered
`409` for both.

**Non-disclosure is unchanged and takes precedence.** Authorization resolves
*first*: an id the caller may not access under the resolved
(`project_id`, agent) pair still yields the non-disclosing
`404 lifecycle_not_found`. `hierarchy_mismatch` is reachable only once the
caller is authorized for **both** ids, at which point naming the mismatch
reveals nothing they were not already entitled to see.

#### Write-once, with idempotent replay

Linkage goes `(NULL, NULL, NULL) → (set, set, set)` and never moves again — not
to another parent, not back to unlinked. Re-requesting the **identical**
linkage is an idempotent no-op, not a conflict. The guard lives in the `UPDATE`
predicate itself, so two concurrent first-links cannot both win; the loser gets
a deterministic `hierarchy_reparenting_conflict`, never last-write-wins.

#### Audit

Refused linkage emits `hierarchy_link_rejected` with a machine-readable
`reason`, committed **after** the rejected transaction has rolled back — a
rejection changes no current state, so that row is its only trace, and
appending it inside the doomed transaction would destroy it.

There is deliberately **no success event**. Linkage is already authoritative in
the Action/Decision row and is committed in the *same* transaction as
`action_recorded`, so an event would duplicate state rather than add history.
That reasoning is only valid because the boundary genuinely exists: all three
creation paths now wrap persist + audit + link in one `immediate_transaction`,
proven by a fault-injection test. Two of them previously committed persistence
first and linked afterwards, which could leave a durable, audited, permanently
unlinked Action.

### 5.5 Projects are provisioned explicitly

**Implicit Project creation is gone.** A Project exists only because an
operator created it through `POST /projects`; presenting an unknown
`project_key`, or one the agent holds no grant for, is refused with the same
non-disclosing 404 used everywhere else on the agent surface.

Resolution has exactly one repository path,
`ProjectService.resolve_key_for_agent`, backed by migration 038's read-only
`resolved_project_grants` view. Recovery joins the same view, so a raw grant
whose key binding disagrees is never authority. `LifecycleService._project_id` — the
old get-or-create helper — is **deleted**, not reduced to a lookup wrapper: a
function whose name and history said "create if missing" must not remain the
entry point to an authorization check.

What this closed: any authenticated agent could previously mint Projects by
varying a header, those Projects carried no meaningful name, description,
owner, or idempotency key, and Project archival was a no-op because
re-presenting an archived key simply produced a fresh Project.

Consequences for operators:

- A deployment starts with **no** Projects. Provision before an agent connects.
  The docker containment and control-plane-outage proofs do exactly this, from
  the trusted plane, and are the worked example.
- Existing auto-created Projects keep working — migration 031 backfills their
  keys and no `project_id` is rewritten.
- `__default__` is an ordinary key: legal, but it must be provisioned like any
  other. An absent project header no longer conjures a Project.

### 5.6 Project lifecycle — `active` → `archived`

A Project has exactly two states and one edge:

```
active ──(archive)──▶ archived
```

There is **no edge out of `archived`**, at either layer:
`ALLOWED_PROJECT_TRANSITIONS` refuses the operation and migration 039's
`projects_status_is_forward_only` trigger refuses the write. Un-archiving would
silently re-admit new Sessions to a Project whose history was closed.

**Archiving is retention, not deletion.** Nothing is removed and no historical
read is revoked — not a Session, Run, Action, Decision, approval, execution, or
audit row. The single effect is:

```
archived Project  ──▶  new Session creation refused (409 project_archived)
                  ──▶  existing Sessions keep their own lifecycle, uncancelled
                  ──▶  all history stays readable through its authorized path
```

Archiving deliberately does **not** cascade. Cancelling a Project's live Sessions
would be orchestration, not a lifecycle mutation, and it would rewrite history
that is still being written. A Run under an archived Project can still be
started and completed, because its Session is still active.

#### Creation fields

Ratified contract, replacing the ambiguity in the entry checklist:

> Require Project `name` and server-derived `owner`; accept optional
> `description` and `metadata`; formally defer repository/workspace identity for
> Phase 2.

| Field | Required | Source | Mutability |
|---|---|---|---|
| `project_key` | yes, non-empty, clears the reserved-prefix gate | request body | immutable binding; a Project may gain more keys |
| `name` | yes, non-empty | request body | mutable |
| `owner` | yes, **server-derived** from the authenticated operator; never read from the body | → `Project.created_by` | **immutable** |
| `description` | no — absent or null is legal | request body | mutable |
| `metadata` | no — defaults to `{}` | request body | mutable |
| repository / workspace identity | **not modeled** | — | — |

`owner` is server-derived so an operator cannot forge attribution. It is not
optional — it is always present, just never caller-supplied.

`description` and `metadata` are optional because no reader requires either, and
requiring `metadata` would force callers to send `{}`, which is evidence of
nothing. Note this is *not* justified by historical compatibility: new-write
validation and historical read tolerance are separate layers, and tightening the
writer would not have made old Projects unreadable.

**Repository identity is deliberately not modeled** — "where applicable" is
resolved as "not applicable in Phase 2". The reason is not migration cost;
SQLite `ALTER TABLE ADD COLUMN` is additive. It is that **no current reader needs
it**: nothing in `src/` resolves a Project from a repository, and a Project may
span several connectors (`domain-model.md`). `project_key` must not be pressed
into the role — it is a caller-facing lookup key with no identity semantics.
Repository-specific values belong in `metadata` until a reader exists. Revisit
when the first path must resolve a Project *from* a repository.

#### Mutation surface

| Operation | Route | Idempotency-Key | Notes |
|---|---|---|---|
| create | `POST /projects` | **required** | durable ledger in `project_keys` |
| update | `PATCH /projects/{id}` | not required | allowlist `{name, description, metadata}`; `status` refused |
| archive | `POST /projects/{id}/archive` | not required | no request body |

Update and archive carry no idempotency key because both are **state-convergent**:
a repeated `PATCH` with the same body converges on the same row, and archive is
guarded by `WHERE status = 'active'`. There is no duplicate-creation risk, and
requiring the header without a durable ledger behind it would be theater.

**A mutation that changes nothing emits no event.** An identical `PATCH` returns
200 having written neither the row nor the audit log; archiving an archived
Project does the same. A second event would put a mutation in the canonical
ordering that never happened — precisely the kind of hole §10.9 cannot tolerate.

Archived Projects still accept descriptive updates: archiving is retention, not
a freeze, and correcting a name on closed history is legitimate.

#### The audit guarantee, scoped honestly

Every Project lifecycle mutation **through `ProjectService`** commits with its
audit event in one transaction, proven by fault injection.

That scope is a real limitation, not a hedge. A SQLite trigger cannot append a
hash-chained audit row, so the schema can enforce identity and direction but
**cannot compel evidence**. Migration 039's triggers protect `project_id`,
`schema_version`, `created_at`, `created_by` and the status direction; they do
not force an event. What keeps the guarantee true is that `ProjectService` is the
only writer, which a census test pins.

---

## 6. Sources of truth

| Fact | Authoritative store | Notes |
|---|---|---|
| Session state | `sessions` table, written **only** through `LifecycleService` | Single writer; every transition inside `immediate_transaction`; caller-supplied state rejected |
| Run state | `runs` table, written **only** through `LifecycleService` | Same discipline |
| Project-key authorization | `resolved_project_grants` view over `project_keys` + `api_project_scopes` | A grant and global key binding must agree on one durable `project_id` |
| Governance records | `actions`, `decisions`, `escalations`/approvals, `executions` | `decisions` is the authoritative live decision record (`docs/database.md`); `ExecutionService` is the sole execution state machine |
| Audit history | `audit_log` | Append-only, hash-chained; never a derived view |
| Metrics | **none — derived** | See below |

**Metrics are derived from durable records.** Phase 2 introduces no
authoritative metrics store. Any counter, rollup, or summary is computed from
the governance records above.

In particular, `GET /projects` derives `session_count`, `run_count`, and
`action_count` directly from the `sessions`, `runs`, and linked `actions` rows
for each Project. No aggregate column or metrics table is written.

`GET /sessions` does the same at the next level down: `run_count`,
`active_run_count`, `action_count`, `decision_count`, `execution_count` and the
representative `active_run` are all computed on read from the authoritative
rows, in a fixed number of statements per page. `final_outcome` is not an
aggregate at all — it is the Session's own `status`, reported only when
terminal, and never inferred from child records.

**Any future stored aggregate is a rebuildable cache, never authoritative
state.** Three consequences bind the metrics work: every aggregate must be
reconstructible from source records alone; a disagreement between an
aggregate and its sources is resolved in favor of the sources, always; and
dropping the aggregate store must cost performance only, never correctness.

Derive-on-read does not scale to unbounded history. When it stops holding,
the answer is a materialized cache plus a reconciliation endpoint — not
promotion of an aggregate to a source of truth.

---

## 7. Lifecycle status corrections

### New Runs begin directly in RUNNING

`LifecycleService.start_run` constructs `Run(status=RunStatus.RUNNING, ...)`
and sets `started_at` at creation. There is no created-but-not-started state
in any Phase 2 flow, and `POST /sessions/{id}/runs` returns a RUNNING run.

The `pending -> running` edge in `docs/domain-model.md` §15.3 does not
describe any code path and is corrected in the same change as this document.

### Reserved PENDING values

`RunStatus.PENDING` and `SessionStatus.PENDING` are **retained as reserved
compatibility values for `schema_version 1.0`**. Both remain legal in the
enums and in the `CHECK` constraints on `runs` and `sessions`.

**Phase 2 creates neither.** Every Session is created `active`; every Run is
created `running`. Readers must still tolerate the values — they are legal in
the schema — but no Phase 2 writer produces them.

The contract is pinned as an **enumeration of production creation entry points**
(`test_every_production_creation_path_commits_active_or_running`), each asserted
on its committed state. A separate diagnostic,
`test_the_known_lifecycle_writer_set_has_not_changed`, inventories the
production *callers* of `domain_store.insert_session` / `insert_run` and fails
when a new one appears — it proves nothing semantic, it says the enumeration has
gone stale and a new caller needs classifying. Note the two primitives
deliberately still accept `PENDING`: constructing historical and compatibility
fixtures depends on it, and the contract is on the creation paths, not on the
persistence primitive.

They are deliberately **not removed** here. Narrowing a `CHECK` constraint
means another table rebuild under a frozen schema version, which is a
migration decision, not a documentation one.

---

### The Session transition matrix

Stated as a table rather than as prose, and enforced by
`voscus.domain_model.lifecycle_transitions.ALLOWED_SESSION_TRANSITIONS`:

| from \ to | pending | active | completed | failed | cancelled | expired |
|---|---|---|---|---|---|---|
| **pending** | — | — | — | — | — | — |
| **active** | — | — | **yes** | **yes** | **yes** | **yes** |
| **completed** | — | — | — | — | — | — |
| **failed** | — | — | — | — | — | — |
| **cancelled** | — | — | — | — | — | — |
| **expired** | — | — | — | — | — | — |

Every cell is enumerated by
`test_every_ordered_status_pair_is_classified`, all thirty-six of them, each
attempted under a fresh operation key. Refusals are `409
invalid_lifecycle_transition`.

**`PENDING` has no outgoing edge.** PENDING remains a legal compatibility value.
Migration 027 did not convert migrated records to PENDING, and no managed Phase 2
lifecycle writer emits it. Readers must continue to accept it, but it has no
modeled outgoing transition.

The value is **not** unreachable, and the contract does not claim it is:
`domain_store.insert_session` accepts it deliberately so fixtures and historical
records can carry it (§7), which is what
`test_a_pending_session_stays_readable_through_the_agent_surface` exercises.
Adding `pending → active` is still declined, because it would mean inventing an
activation surface for a state no managed writer produces and reopening the
deliberate no-reopen rule (`domain-model.md` §15.2).

**Terminal states have no outgoing edge, including to themselves.** A Session is
never reopened; a new Session is created instead.

### Replay is identified by the key, never by the resulting status

A repeated request is not a transition, and the two are answered in that order:

> An **exact replay** exists only when the stored `completion_idempotency_key`
> equals the supplied operation key **and** the stored `completion_fingerprint`
> equals the computed fingerprint. An exact replay returns the stored record
> **before** evidence and transition validation. A request carrying a **new**
> operation key against a terminal record is a new request and returns **409**,
> even when it asks for the status the record already holds.

So `completed → completed` is forbidden as a transition and legal as a replay,
and which one a caller gets depends entirely on the idempotency key presented.

The ordering is load-bearing in one specific way: **replay precedes evidence
validation** so that a Session completed before the evidence rule existed — a
historical `failed` row with no summary — still replays on its original key. A
committed record is history, and history is not re-validated against rules it
predates.

This applies symmetrically to `PATCH /runs/{id}`. One rule for one concept: the
alternative was Sessions answering 409 and Runs answering 200 to the same
question.

> **Announced change.** Both surfaces previously returned 200 when the stored
> status already equalled the requested one, whatever key was presented.

### Terminal outcome evidence

| Terminal status | Reason / failure code | Final result summary | Storage | API field |
|---|---|---|---|---|
| `completed` | none (forbidden) | optional | `sessions.summary` | `summary` |
| `failed` | `failure_code = "reported_failed"`, server-set | **required, non-empty** | `sessions.failure_summary` **and** `sessions.summary` | `summary` |
| `cancelled` | the reason **is** the summary | **required, non-empty** | `sessions.summary` | `summary` |
| `expired` | none (reaper-supplied) | optional | `sessions.summary` | `summary` |

A missing required summary is `400 invalid_request`, **not** 409: a malformed
request is not a lifecycle conflict, and collapsing the two would tell a caller
their Session is closed when it is open. Emptiness is checked after `.strip()`,
so a single space does not satisfy it — but the caller's exact bytes are what
gets stored and fingerprinted, because normalizing before hashing would let two
different requests replay as one.

**Known limitation, accepted deliberately.** `failure_code` names the *source* of
the failure report ("the agent reported this Session failed"), not its cause, so
**Phase 2 has no machine-readable causal reason for a failed Session**; the
narrative `summary` carries both reason and result. A caller-supplied code would
need a bounded vocabulary Phase 2 has not ratified, and free text is a second
summary field with no queryable vocabulary. A later chunk adding a bounded enum
must also join it to the replay fingerprint.

### Child Runs and Session completion

```
ACTIVE ──▶ COMPLETED   refused while any child Run is pending or running
ACTIVE ──▶ FAILED / CANCELLED / EXPIRED   permitted regardless
```

Only `COMPLETED` is gated (`409 session_has_running_runs`). Declaring a Session
successfully complete while a child is still executing makes the recorded history
self-contradictory; failing, cancelling or expiring it claims no such thing.

Gating every terminal edge was rejected: it would leave the future session reaper
unable to expire an abandoned Session whose Runs were abandoned with it, and the
only way out would be cascade cancellation — orchestration this layer does not do.

The guard is on **all** non-terminal Run states, `pending` and `running`, derived
as the complement of `TERMINAL_RUN_STATUSES`. `complete_run` does not check
Session status, so a Run under a terminal Session stays closable and the history
remains completable.

This is lifecycle consistency, **not scheduling**: sibling Runs still start
freely while another is running (§4).

### Open Executions and Session completion

```
ACTIVE ──▶ COMPLETED   also refused while any Execution in the Session is unresolved
ACTIVE ──▶ FAILED / CANCELLED / EXPIRED   permitted regardless
```

`409 session_has_open_executions`, and only on `COMPLETED`, for the same reason
the Run guard is: the other three edges claim no success. Unresolved means the
complement of `TERMINAL_EXECUTION_STATUSES` — `pending`, `authorized`,
`executing`, `timed_out`, `unknown` — derived rather than enumerated, so a
future status is blocking by default.

**`timed_out` and `unknown` are in that set deliberately.** They are not
terminal (§ the execution state machine): reconciliation may still settle either
as SUCCEEDED or FAILED. A Session that declared itself complete over one would
be asserting an outcome nobody knows yet, and the reconciliation that follows
could contradict closed history.

The guard runs inside the same `BEGIN IMMEDIATE` as the Session transition, so
nothing can open between the check and the write, and a refusal writes nothing
at all — not the row, not an audit event.

#### Three membership rules, and why they differ

`executions.session_id` and `run_id` are nullable and carry no hierarchy trigger
(§5.4), and `POST /executions` passes only `project_id` — so an ordinary
Execution under a Session has NULL in both, and only its Action links it there.
Three features therefore answer "the Session's Executions" differently, on
purpose:

| Rule | Reaches the Session by | Agent-filtered | Used by |
|---|---|---|---|
| **Safety membership** | own `session_id`, `run_id` ∈ Runs(S), **or** Action ∈ Actions(S) | no — fail closed | the completion guard |
| **Visible membership** | own `session_id` or Action ancestry | yes | `execution_count` on `GET /sessions` |
| **Display ancestry** | own `session_id` or Action ancestry | **no** — entity-scoped | `last_activity_at` |

Run-only ancestry is excluded from the latter two because
`executions.action_id` is NOT NULL: an Execution whose Run is in the Session but
whose Action is not is a hierarchy anomaly. The guard must fail closed on it; a
count and a timestamp must not present an anomaly as ordinary history.

Display ancestry is not agent-filtered because activity is a fact about the
entity, and the same derivation serves the operator detail routes, where
filtering by an agent would be wrong. The count is filtered because it is a
visibility number on an agent-scoped listing.

#### Known limitation, deliberately not fixed here

The guard is **point-in-time**. Executions are not hierarchy-linked, so nothing
stops one being *created* against a Session that has already completed — the
CHECK/trigger layer that closes this for Actions (§5.4) does not apply to
`executions`, which legitimately carries project-only rows. Closing it means
deciding what Execution linkage must mean, which is a schema change rather than
a guard.

**No cascade.** Cancelling, failing or expiring a Session leaves every child Run
and Execution byte-identical and independently closable afterwards, exactly as
archiving a Project does not cascade (§5.6).

#### Announced changes

- Completing a Session — through `PATCH /sessions/{id}` **or** the new
  `POST /sessions/{id}/complete` — now returns `409
  session_has_open_executions` where an unresolved Execution exists. Previously
  it succeeded.
- `GET /sessions?agent_id=<another agent>` now returns `400 invalid_request`.
  The filter was previously accepted and silently ignored.
- `last_activity_at` can report a **later** instant wherever Action-linked
  Executions exist, on the agent and operator detail routes alike, because the
  shared derivation now reaches Executions through their Action. It never moves
  backwards.

### A closed Session or Run accepts no new Actions

Enforced in `domain_store._link_hierarchy` — the single primitive every linkage
writer passes through — as a predicate inside its guarded UPDATE, requiring the
Session `active`, the Run `running`, and both to belong to the claimed tree.

It lives there rather than only at the routes because the route check and the
linking write are in one transaction for `/decisions` but **not** for the guarded
and gateway paths, which validate in the route and link later inside the
runtime's or the gateway service's own transaction. Between the two, a lifecycle
can close.

Identical linkage replay stays legal regardless of lifecycle state: re-requesting
the linkage a row already has is a no-op, decided before any lifecycle check.

---

### The Run transition matrix

Enforced by `voscus.domain_model.lifecycle_transitions.ALLOWED_RUN_TRANSITIONS`,
which is the **sole** authority: `complete_run` carries no membership guards of
its own, so a change to the table is a change to enforced behaviour.

| from \ to | pending | running | succeeded | failed | cancelled | timed_out |
|---|---|---|---|---|---|---|
| **pending** | — | — | — | — | — | — |
| **running** | — | — | **yes** | **yes** | **yes** | **yes** |
| **succeeded** | — | — | — | — | — | — |
| **failed** | — | — | — | — | — | — |
| **cancelled** | — | — | — | — | — | — |
| **timed_out** | — | — | — | — | — | — |

All thirty-six ordered pairs are enumerated by
`test_every_ordered_run_status_pair_is_classified`, each under a fresh operation
key. Refusals are `409 invalid_lifecycle_transition`.

`WHERE status = 'running'` remains on the guarded UPDATE purely as the
compare-and-swap guard against a concurrent writer — not as a transition rule.
Because that predicate and the matrix would answer identically, the claim that
the matrix decides is pinned by source-contract tests
(`test_the_guarded_update_matches_running_only`,
`test_complete_run_delegates_every_transition_rule_to_the_matrix`) rather than by
a behavioural assertion that cannot distinguish them.

**`PENDING` has no outgoing edge**, matching Sessions. PENDING remains a legal
compatibility value: migration 027 did not convert migrated records to PENDING,
and no managed Phase 2 lifecycle writer emits it. Readers must continue to accept
it, but it has no modeled outgoing transition.

> **Announced change.** The guarded UPDATE previously matched `status IN
> ('pending', 'running')`, so a PENDING Run *could* be completed. It now returns
> `409`. No managed writer creates such a Run, and a Run completed from PENDING
> had no `started_at` — so it was already unreadable through the SDK and its
> duration underivable. Nothing usable is stranded.

Replay is a separate axis, identified by the completion idempotency key **and** a
matching fingerprint, and answered before the matrix is consulted — so
`succeeded → succeeded` is forbidden as a transition and legal as a replay,
depending entirely on the key presented.

### Run terminal evidence

| Status | Reason required | `failure_code` | Summary stored |
|---|---|---|---|
| `succeeded` | no | forbidden | optional |
| `failed` | **yes**, non-empty | `"reported_failed"` (server-set) | `summary` **and** `failure_summary` |
| `cancelled` | **yes**, non-empty | forbidden | `summary` |
| `timed_out` | no | forbidden | optional |

Emptiness is checked after `.strip()`, so a single space does not satisfy it; the
**unstripped** value is stored and fingerprinted, because normalizing before
hashing would let two different requests replay as one. A missing required reason
is `400 invalid_request`, not `409` — a malformed request is not a lifecycle
conflict, and the two carry different exception types so the routes cannot
collapse them. `TIMED_OUT` needs no reason for the same reason a Session's
`EXPIRED` does not: it is machine-generated, with nothing a caller could honestly
supply.

> **Announced change.** Failing or cancelling a Run with no summary previously
> returned `200`.

**Both fields are readable over HTTP.** `failure_code` and `failure_summary` are
returned on every Run body — `POST /sessions/{id}/runs`, `GET /runs/{id}` and
`PATCH /runs/{id}` all share `_run_body`. They were stored on the row from the
start but absent from every response, so the FAILED/CANCELLED asymmetry the
domain model enforces was invisible to the operator who most needs it.

**The same known limitation as Sessions applies, deliberately.** `failure_code`
names the *source* of the failure report ("the agent reported this Run failed"),
not its cause. It is the constant `"reported_failed"` whenever it is set, so it
is **not an error taxonomy** and must not be branched on as one — Phase 2 has no
machine-readable causal reason for a failed Run, and the narrative `summary`
carries both reason and result. A later bounded enum would arrive as a separate
field and would also have to join the replay fingerprint.

Consequently the two summary fields are not interchangeable. `summary` is "the
reason this Run ended" for both required-reason statuses; `failure_summary` marks
the narrower fact that the ending was a *reported failure*, and stays null for
`cancelled` even though a cancellation reason is required.

### Run duration is derived, never stored

Every Run body — `POST /sessions/{id}/runs`, `GET /runs/{id}` and
`PATCH /runs/{id}` all share one serializer — returns:

```
duration_seconds: number | null = (completed_at - started_at).total_seconds()
```

`null` whenever either endpoint is missing — a running Run has no end, a
historical PENDING row has no start. **No rounding**, and explicitly not
`timedelta.seconds`, which is the seconds component *within* a day and would
report a 25-hour Run as 3600. The SDK exposes the same value under the same name
as a computed property, so there is no second stored copy to drift.

### Run provenance: the reserved `voscus.*` metadata namespace

Three keys, inside the existing `metadata` object, recording where a Run came
from:

| Key | Owner | Constraint |
|---|---|---|
| `voscus.sdk_version` | **SDK** | non-empty string, ≤ 64 chars |
| `voscus.framework` | **caller (self-reported)** | non-empty string, ≤ 64 chars, `[a-z0-9._-]+` |
| `voscus.environment` | **caller** | non-empty string, ≤ 32 chars, `[a-z0-9._-]+` |

The namespace is **closed**: any other `voscus.*` key is refused with `400
invalid_request`, so caller metadata cannot homestead the reserved prefix and
later be depended on. Validation lives in
`voscus.domain_model.provenance` and is called from **the service**, not only the
route, so a direct `SessionRunLifecycleService` caller cannot bypass it.

`voscus.environment` is an **open bounded label, not a closed enum**. Only shape
is validated. `development`, `staging`, `production` and `ci` are conventional
examples, not an enforced vocabulary — real deployments also use `qa`, `sandbox`,
`preprod` and per-tenant names, and since the field is observational an
unrecognised label costs nothing. Narrowing it later is a validation-and-docs
change, not a migration.

`voscus.framework` is **caller-self-reported and has no SDK parameter.** There is
no framework integration adapter in this repository, so a generic
`framework=` argument described as automatically detected would document a
capability that does not exist. The SDK populates only `voscus.sdk_version`, and
performs **no host inspection** — no environment variables, machine
configuration, paths, or cloud metadata.

**These are observational provenance only.** They are never inputs to
authorization, policy evaluation, lifecycle state, idempotency identity, or
hierarchy validation. Absent means "not recorded", never an error.

**Ownership is defined at two levels, because "unforgeable" is unachievable over
HTTP.** The server receives one JSON body and cannot distinguish a key the SDK
set from one a caller typed; moving the signal to a header only relocates the
problem. So: the **SDK** owns `voscus.sdk_version` and overwrites any caller value
for that key, meaning every request the SDK issues carries the real version; the
**server** validates shape and records the result as **self-reported provenance,
never verified fact**. That is acceptable precisely because nothing decides
anything on it.

**Provenance is excluded from the creation fingerprint**, by an allowlist of the
three known keys rather than by prefix. Without this, an SDK upgrade would change
the fingerprint of an otherwise identical retry and turn it into a `409`. An
allowlist rather than a prefix strip keeps the two rules independent: an
unrecognised reserved key is *refused*, never silently dropped out of identity.

Because the algorithm changed, `start_run` compares stored intent in two tiers: a
direct fingerprint match, or — for a Run stored *before* the exclusion existed —
a normalized fingerprint recomputed from the stored row's own `session_id`,
`objective` and metadata. The stored Run and its provenance are never rewritten
during a replay: provenance is **first-write-wins**.

### Three identity fields on a Run, three meanings

| Field | Meaning |
|---|---|
| `owner_agent_id` | **authorization ownership** — every ownership predicate filters on it |
| `initiated_by` | **Run initiator**, domain evidence on the canonical record |
| `voscus.*` metadata | **observational provenance**, never authority |

Managed Runs currently set the first two to the same value; they are distinct
concepts that happen to coincide, and a future non-agent initiator would separate
them. Note the pre-existing collision with `Action.initiated_by`, which holds an
`ActionOrigin` rather than an actor id (§10.4).

### Reserved Run fields stay reserved

`sequence_number`, `parent_run_id` and `retry_of_run_id` remain schema-reserved
and unpopulated (§4), and migration **040** now enforces that structurally rather
than by convention. Three triggers, all scoped to **managed** Runs — those
carrying `owner_agent_id`, the same discriminator migration 038 already uses:

- a managed Run may not be inserted already carrying reserved values;
- a Run carrying reserved values may not *become* managed;
- a managed Run's reserved fields are immutable.

A fail-closed preflight refuses to migrate while any managed row already
violates the invariant, so a violation is reported rather than silently frozen.

Historical **ownerless** Phase 1 rows keep whatever values they carry and stay
readable through `domain_store.load_run`. They are not reachable through the
agent HTTP surface and never were — `_owned_run_row` filters on
`owner_agent_id` — which is the non-disclosure ownership contract, not something
these triggers change.

Reopening remains straightforward: a future migration drops or replaces the
triggers by name, exactly as migration 033 drops and recreates migration 030's
execution triggers.

---

## 7b. Identity, timestamps, activity, and legacy records

Everything in this section exists to make one thing safe: building a durable read
model on top of the lifecycle. A projection that sorts by time, pages by
identifier, or shows "last active" is only as trustworthy as the guarantee that
those values do not move underneath it.

### The identity contract

Every governed entity has exactly one canonical identifier, **generated by the
server**. No caller supplies one, on any surface.

| Entity | Identifier | Currently generated as | Immutable | Replay |
|---|---|---|---|---|
| Project | `project_id` | `new_id()` (uuid7) | yes (039) | same key → same id |
| Session | `session_id` | uuid7 | yes (041) | same key → same id |
| Run | `run_id` | uuid7 | yes (041) | same key → same id |
| Action | `action_id` | uuid7/uuid4 (engine) | yes (041) | — |
| Action relationship | `relationship_id` | uuid7 | yes (035: no UPDATE, no DELETE) | identical edge replays |
| Decision | `decision_id` | uuid4 (`store.py`) | yes (041) | — |
| Approval | `escalation_id` | uuid4 (`store.py`) | yes (041) | — |
| Execution | `execution_id` | uuid7 | yes (041) | same key → same id |

**Identifiers are opaque strings.** The generator column above is *descriptive,
not prescriptive*: nothing parses a UUID version out of an id, and no validation
rejects a preserved legacy format. The uuid4/uuid7 mix is a historical fact about
when each writer was built, and rewriting durable identifiers to make them
uniform is precisely what the compatibility policy forbids.

**`approval_id` is an API and domain alias for the persisted `escalation_id`.**
There is no `approvals` table; `load_approval` reads
`escalations WHERE escalation_id = ?`. One durable identifier, two names by layer.

**`project_id` is not `project_key`.** The key is the caller-facing string an
agent presents; the id is the durable authorization subject. `project_keys` has
deliberately *no* `UNIQUE(project_id)`, so several keys may resolve to one
Project. Neither is a request id, an idempotency key, an agent id, or a
repository identity.

### The timestamp contract

**Timestamps are UTC instants, serialized as ISO 8601 with an explicit
`+00:00`.** That is the one wire form on every response. `Z` is accepted on input
and never emitted. A naive value is read as UTC, never as local time.

**`+00:00` means converted to UTC, not merely labelled.** An aware value that
arrives on another offset — `2026-01-01T07:00:00-05:00` — is serialized as
`2026-01-01T12:00:00+00:00`. The instant never moves; only its spelling does.
This matters beyond tidiness: two offsets naming the same instant do not compare
equal as text, so a client diffing or ordering responses would order them
wrongly.

Serialization goes through a single helper, `format_utc`, which accepts a
`datetime` **or a raw database string**. That second case is not a convenience:
operator list endpoints hand back values straight off the row, and columns
written by SQLite's `DEFAULT CURRENT_TIMESTAMP` are stored as
`'YYYY-MM-DD HH:MM:SS'` — space separated, with no offset at all. Before this,
`GET /approvals` returned exactly that, leaving clients to guess a zone.

> **Announced change.** `GET /approvals` (`requested_at`, `responded_at`,
> `expires_at`), `GET /approvals/{id}` (timeline `timestamp`) and
> `GET /projects/{id}/sessions` (`started_at`, `ended_at`) previously emitted the
> stored value verbatim, which for those columns carried no timezone offset. They
> now emit the canonical `+00:00` form. **Stored values are unchanged.**

**Normalization happens on output only.** Several queries order by `created_at`
lexically, so changing what is stored would make new rows sort against old ones by
punctuation rather than by time.

**Generation authority.** New timestamps are written by server or database code.
A caller-supplied `started_at` is refused as an unknown field, and
`actions.timestamp` — which *is* caller-supplied — is never read as evidence of
when anything happened.

**Scope.** This contract governs domain and API timestamps. The
`operation_ledger` is deliberately **outside** it: its defaults, its touch
trigger, and both `_format_ts` and `_parse_ts` all use `'%Y-%m-%d %H:%M:%S'`, and
its queries order that column lexically. Every producer and consumer agrees, so it
is internally consistent. Converting any one piece alone — the trigger, say —
would introduce a mixed-format ordering defect and break `_parse_ts` on the next
read. Normalizing it is a coordinated migration covering defaults, trigger,
formatter, parser, existing rows and every ordering query together.

**Which timestamps exist, and their rules** (enforced by migration 041):

| Fact | Where | Rule |
|---|---|---|
| creation | `created_at` | immutable, on every entity |
| start | `sessions.started_at` (NOT NULL), `runs.started_at` (nullable) | immutable — cannot move forward, backward, or away |
| terminal | `sessions.ended_at`, `runs.completed_at` | written once, from null; never rewritten; never before `started_at` |
| cancelled / expired | **not separate columns** — `status` plus the one terminal timestamp | terminal status and terminal timestamp must agree, on INSERT and UPDATE |
| durable mutation | `runs.updated_at`, `projects.updated_at` | moves only for a durable mutation; never for a replay, a refusal, or a read |
| last activity | derived, no column | see below |

`executions` keeps per-outcome columns (`cancelled_at`, `timed_out_at`,
`unknown_at`, …) because it has a richer terminal vocabulary; Sessions and Runs do
not, and adding them would create a second value that can disagree with `status`.

**`escalations.created_at` is immutable too**, like every other entity's. An
earlier draft exempted it, reasoning that `expires_at >= created_at` makes the
two a pair and that freezing one would leave "raised long ago, now past due"
unrepresentable. **That reasoning was wrong.** An approval becomes past due
because time passes, and its deadline can still be moved — `expires_at` is a
separate, still-writable column. The exemption bought nothing but a convenient
test fixture, which is not a reason to leave a creation time rewritable in
production. A test that needs a historical approval now *records* one rather
than rewriting a fresh one.

The pairing is enforced in the database as well as in the model:
`expires_at >= created_at` on INSERT and UPDATE. `escalations.resolved_at` is
written once, the exact analogue of a Session's `ended_at`.

**`sessions.updated_at` does not exist, and is not added.** A Session's only
durable mutation is its terminal transition, already stamped by `ended_at`; a
second column would be a copy that can drift. `runs.updated_at` is retained for
compatibility and records *any* durable Run mutation — today it advances only on
terminal completion, because `PATCH /runs/{id}` is that transition and Runs have
no exposed non-terminal mutation.

**Comparisons use `datetime()`, never text order.** Once two values share a date
prefix, `' '` (0x20) sorts before `'T'` (0x54), so a space-form `14:00` compares
as *earlier* than an ISO `13:00`. Migration 041's ordering guards and the
activity derivation both normalize before comparing; a lexical check would miss
exactly the violations that matter.

**Ordering is checked on INSERT as well as UPDATE, and fails closed.** Guarding
only UPDATE leaves the front door open: one INSERT can land a row whose
completion precedes its start, and the status/timestamp equivalence above passes
it because both columns are present. And because `datetime('not-a-time')` is
`NULL` — and `NULL < x` is `NULL`, which SQLite treats as false — a bare
comparison *admits* an unparseable timestamp instead of refusing it. The guards
therefore refuse on either condition: out of order, **or** unreadable. A string
SQLite cannot interpret as a time is not a timestamp.

### `last_activity_at` — derived from trusted records

Returned on every Session and Run body (`POST`, `GET` and `PATCH` alike, since
they share one serializer) and on the SDK models. **There is no column**: it is
computed from committed rows, so there is nothing to backfill, nothing to keep in
sync, and no cached copy that can disagree with the records it summarizes.

**What counts**

| Source | Timestamps |
|---|---|
| Session | `started_at`, `ended_at` |
| Run | `started_at`, `completed_at`, `updated_at` |
| Linked Action / Decision | `created_at` |
| Approval | `created_at`, `resolved_at` |
| Execution | `created_at`, `authorized_at`, `started_at`, `completed_at`, `cancelled_at`, `timed_out_at`, `unknown_at` |

A Session's activity includes all of its Runs'. Approvals are reached through
their Decision, because `escalations` carries no `session_id` or `run_id` of its
own.

**Executions are reached through their Action as well as through their own
linkage columns**, for the same reason and with more consequence.
`executions.session_id` and `run_id` are nullable with no hierarchy trigger
(§5.4), and `POST /executions` passes only `project_id` — so for ordinary
traffic both are NULL and the Action is the only path. Without that branch, an
Execution the completion guard treats as open would never advance the Session's
activity: one record, two contradictory stories. An Execution reachable both
ways contributes twice, which is free, because these candidates feed a `MAX`.

> **Announced change.** `last_activity_at` can now report a later instant
> wherever Action-linked Executions exist — on `GET /sessions`, the Session and
> Run detail bodies, and the operator detail routes, which share the derivation.
> It never moves backwards, and no stored value changed.

**Entity-scoped, never agent-scoped.** A Session's activity is the latest
trusted work *on that Session*, whoever performed it: the Action, Decision and
Execution branches carry no agent predicate. That is what lets the operator
routes share one derivation, where filtering by an agent would be actively
wrong. The agent-scoped counts on `GET /sessions` answer a different question —
what may this caller see — and are filtered separately (§7, "visible
membership" vs "display ancestry").

**What deliberately does not count.** Reconciliation attempts
(`last_reconciliation_attempt_at`, moved by an UNKNOWN → UNKNOWN retry the
execution service itself documents as "not a matrix transition") and lease
heartbeats are *operational*, not governed work. Counting them would let a
background reconciler keep a stalled Run looking active indefinitely with no new
governance record. That evidence stays fully readable in its own right.

**Properties.** Unforgeable — every contributing value is a server-written
column, so caller metadata, the reserved `voscus.*` keys, request timestamps and
`actions.timestamp` contribute nothing. Previews, refused transitions,
rolled-back writes and exact replays leave no row and therefore move nothing.
Ownership-scoped, because it is derived inside the already-filtered reads.
Reading a terminal Run mutates nothing. **Project archival does not change it** —
archival is a Project-level state change that creates no Session or Run record.

**Monotonic under supported writers**, not structurally. No production code
deletes from `actions`, `decisions`, `escalations` or `executions`, and after 041
the contributing timestamps are immutable, so the maximum cannot move backwards.
The tables are not delete-protected, so this is a guarantee about shipped writers;
absolute monotonicity would require deletion protection or deriving from the audit
chain.

**Precision** is bounded by the coarsest contributing column: the
`DEFAULT CURRENT_TIMESTAMP` columns store whole seconds, so a Decision recorded in
the same second a Run started may not advance the value.

If a future list endpoint needs to sort by this at scale, the upgrade is a cache
declared non-authoritative and rebuildable from this same derivation — never a
second source of truth.

### Legacy records: two shapes, not one

- **Hierarchy orphan** — a Phase 1 Action, Decision, Execution or Approval with no
  Phase 2 linkage (`project_id`, `session_id`, `run_id` all null).
- **Legacy-unowned lifecycle row** — a Session or Run that *has* Project linkage
  but no `owner_agent_id`.

They behave differently, so "a legacy record is unreachable through Project-scoped
paths" is false in both directions:

| Shape | Current HTTP behavior |
|---|---|
| Orphan Action / Decision | Database-readable. HTTP-visible only through an operation that independently authorizes the owning agent |
| Orphan Execution | **`GET /executions/{id}` still returns it to its owning agent** — that route authorizes against the owning Action's `agent_id` and never consults Session/Run ownership |
| Orphan Approval | Operator/admin `/approvals` paths only; there is **no agent Approval read path at all** |
| Legacy-unowned Session | Hidden from agent reads (`_owned_session_row` filters on `owner_agent_id`); **visible on `GET /projects/{id}/sessions`**, which spans all agents by design |
| Legacy-unowned Run | Hidden from agent reads; **visible on `GET /projects/{id}/runs`** and `GET /projects/{id}/runs/{run_id}` (Chunk C), which span all agents by design — the same rule as Sessions. Its null `owner_agent_id` is reported, never invented |

Agent ownership and Project linkage are independent: neither absence implies the
other. An Approval's orphan status is derived from its `project_id` and its
Decision/Action ancestry, since it has no linkage columns of its own.

**Rules.** Orphans are retained and audited exactly as before; no Project is
fabricated to make one presentable; unknown Project keys keep the existing
non-disclosing rejection and never mint a Project; a half-linked request is
`409 incomplete_hierarchy`. `domain_store.load_canonical_action`,
`load_decision`, `load_approval` and `ExecutionService.get_execution` are
**database readers, not authenticated operator endpoints** — "readable" through
them says nothing about who may see the record over HTTP.

**Linkage.** The primitive permits unlinked → fully linked exactly once, and that
behavior is preserved. **No public surface performs it**: every caller
(`/decisions`, `AgentRuntime`, the GitHub gateway) links an Action it created in
the same transaction. That is what makes `created_at` a faithful join time today,
and it is a *precondition*: there is no `linked_at` column and no success-side
linkage audit event, so **a future reconciliation API must carry its own link
timestamp**, and must be explicit, deterministic, audited, idempotent, and must
never reparent an already-linked record. None exists in this chunk.

**Timelines.** No timeline endpoint exists yet, so "orphans do not appear in
Project/Session/Run timelines" is recorded here as a rule for the future read
model rather than asserted by a test. What is tested is the boundary that does
exist: an orphan contributes nothing to any Run's `last_activity_at`.

## 7c. The read model — ordering, cursors, and filters

Everything in 7b exists to make this section safe. A projection that sorts by
time and pages by identifier is only trustworthy if those values do not move
underneath it, which is what migrations 039/041 fixed and what 042 completes.

### Sort keys are per entity, NOT NULL, and immutable

| Entity | Sort key | NOT NULL since | Immutable since |
|---|---|---|---|
| Project | `created_at` | 006 | 039 (`projects_identity_is_immutable`) |
| Session | `started_at` | 006 | 041 |
| Run | `created_at` | 006 | 041 |
| Action | `created_at` | 001 | 041 |
| Approval | `escalations.created_at` | 001 | 041 |

**`runs.started_at` is deliberately not the Run sort key.** It is nullable —
a legacy PENDING Run has no start — and a nullable sort key is silently
unreachable (below). `runs.created_at` is NOT NULL and immutable, so it carries
the order instead. `started_at`, `completed_at` and `ended_at` remain fully
supported as *filters*; only the *sort* key carries these two requirements.

**Why NULL is not merely untidy.** The normalization returns NULL for a value
SQLite cannot read, and `WHERE normalized < ?` is then NULL — which SQLite
treats as false — so the row is excluded from every page after the first. Under
`DESC` ordering NULLs sort last, so such a row is reachable only if page one
happens to run to the end. No error, no warning; the record simply stops
appearing. Migration 042 closes this from both directions: a **preflight** for
rows that already exist, and a **`BEFORE INSERT` guard** per sort key for new
ones. `NOT NULL` alone is insufficient — it prevents absence, not
`created_at = 'not-a-time'`.

The INSERT-only guards are sufficient **because** those columns are already
immutable. That is a dependency, not a coincidence: a future migration that
relaxes one of the 039/041 immutability triggers must add the matching UPDATE
guard in the same change.

### Ordering is normalized, and resolves to milliseconds

One expression, `voscus.db.listing.NORMALIZED_INSTANT`, is used by every
`ORDER BY`, every cursor comparison, every date-filter bound, and — verbatim —
by migration 042's expression indexes. It resolves both stored shapes to a real
UTC instant, *converting* non-UTC offsets rather than relabelling them.

Resolution is **milliseconds** (`%f` yields `SS.SSS`). Millisecond chronological
ordering is preserved; **sub-millisecond ordering is not promised** — two values
differing only in microseconds tie, and the canonical entity id breaks the tie.
Legacy `DEFAULT CURRENT_TIMESTAMP` columns store whole seconds, so ties are
common there and the id carries the order within a second. Date-filter bounds
are normalized through the same expression, so a range comparison never mixes
precisions.

The total order is therefore **(normalized instant, canonical id)**, both in the
same direction. Direction is per query: the two Project surfaces are ASC (they
were before Chunk C, and an endpoint must not silently flip order when a caller
switches from `offset` to `cursor`); the newest-first surfaces are DESC.

### Cursors

Opaque, versioned, size-capped, HMAC-signed, and bound to their query.

**A cursor carries no authorization.** No principal, agent id, project id or
credential is in the payload, and a structural test enforces that. Ownership
predicates are re-applied from the authenticated principal on every page, so a
cursor that reached the wrong caller still cannot widen what they see.

**It is signed because it is semantically authoritative.** A cursor may carry a
pinned `as_of` instant used to decide whether an Approval reads as pending or
expired. An editable payload would let a caller change that domain output, not
merely their scroll position. Signing is unconditional — an optional signature
is a downgrade hole — so `VOSCUS_CURSOR_SIGNING_KEY` is required for cursor-mode
requests and its absence is a fail-closed `503 cursor_signing_unavailable`.
Legacy offset pagination is unaffected.

**Binding.** The payload names the query kind, a fingerprint of the authenticated
scope, and a fingerprint of the normalized filters. Replaying a cursor against a
different kind, scope, or filter set is a deterministic `400`, rather than being
answered from a position that means nothing in the new ordering.

`limit` is **excluded** from the filter fingerprint: page size changes how much of
an ordered sequence is returned, never which records are in it, so binding it
would forbid a client changing page size mid-traversal for no safety gain.
`as_of` is excluded for a related reason — it is carried *by* the cursor, so
folding it into the fingerprint that validates the cursor would make every token
single-use.

### Consistency model — what a traversal promises

- **Ordering is stable across pages**, because sort keys are immutable.
- **Filter membership is evaluated live, per request.** This includes lifecycle
  `state` filters *and* completion-range filters: `completed_at` / `ended_at` are
  **not** immutable — they move once, from NULL to a terminal value. A row can
  therefore enter or leave a filtered set mid-traversal.
- **A traversal is not a database snapshot** unless an endpoint explicitly pins
  an `as_of`.
- New records inserted *before* the cursor position do not cause duplicates on
  later pages, because the boundary is a keyset comparison, not an offset.

### `last_activity_at` is returned, never ordered or filtered by

**Ordering by it is refused on soundness grounds.** It is derived from child
rows, so it is mutable; keyset pagination over a mutable sort key serves rows
twice or skips them. Materializing it into a column would have the identical
defect, so this is not a performance deferral — there is nothing sound to index,
and no "activity ordering index" is added.

**Filtering by it is refused as a product decision.** It is derived and unstored,
so predicating on it would mean recomputing the derivation for every candidate
row with no index possible. `activity_from` / `activity_to` return a typed
`400 unsupported_filter` — named explicitly rather than falling through as an
unknown filter, so a caller learns this is a capability gap rather than a typo,
and so it can never become an accepted-then-ignored parameter.

The **value is still returned** on Session and Run reads, derived from committed
rows exactly as 7b specifies. The general date-range requirement is met in full
over the immutable `created` / `started` / `completed` fields.

### Query cost is bounded, not merely small

`last_activity_for` answers for many entities in a fixed two statements; the
singular helpers delegate to it, so there is one derivation rather than two
implementations and a test asserting they agree. The guarantee asserted in tests
is **invariance** — the statement count for a one-item page equals the count for
a fifty-item page — rather than an exact number, which would churn on any
refactor while still passing if the count grew linearly for another reason.

Two long-standing full scans are also closed: `decisions.session_id` and
`executions.session_id` have been unindexed linkage columns since migration 033,
so deriving a Session's activity scanned both tables end to end.

---

## 8. Non-goals

Phase 2 does **not** build:

- **Workflow-level policy evaluation.** Policy is evaluated per Action.
  Phase 2 records the hierarchy an Action sits in; it does not evaluate
  policy against a Run, Session, or Project as a unit.
- **Fleet controls.** No cross-agent administration, no fleet-wide pause or
  quota, no multi-deployment coordination.
- **Scheduling and quotas.** See §4 — no concurrency limits, fairness, or
  backpressure.
- **AI-generated summaries.** Every summary field is caller-supplied or
  computed deterministically from records. No model output enters the
  governance path, consistent with `docs/explanation_engine.md`.
- **Polished analytics dashboards, fleet administration UI, and advanced
  reporting.**

### Dashboard UX — partially in scope

Phase 2 does **not** declare all UI out of scope.

**In scope:** a minimal read-oriented UI over projects, sessions, runs,
actions, decisions, approvals, and executions. This UI consumes only
endpoints Phase 2 actually ships.

**Blocked on:** Projects APIs, session/run list endpoints, and the timeline —
**none of which exist at Phase 2 entry.** At the time of writing the only
lifecycle endpoints are `POST /sessions`, `GET`/`PATCH /sessions/{id}`,
`POST /sessions/{id}/runs`, and `GET`/`PATCH /runs/{id}`. There are no list,
timeline, or metrics endpoints. UI work must not begin against endpoints that
do not yet exist.

---

## 9. Contract test coverage

Per this repository's rule that a security- or contract-sensitive behavior
must be **both documented and enforced by tests**, every normative claim in
this document is pinned by a named test.

| Claim | Section | Test |
|---|---|---|
| Multiple Runs may be RUNNING concurrently in one Session | §4 | `test_multiple_runs_are_running_concurrently_in_one_session` |
| Starting a sibling Run leaves the existing Run byte-identical | §4 | `test_starting_a_sibling_run_leaves_the_existing_run_untouched` |
| Every production creation path commits ACTIVE / RUNNING | §7 | `test_every_production_creation_path_commits_active_or_running` |
| A reserved PENDING Session stays readable | §7 | `test_a_reserved_pending_session_stays_readable` |
| The update API does not accept `actor` at all | §3 | `test_the_api_refuses_to_change_a_session_actor` |
| Direct SQL cannot reassign a Session's actor | §3 | `test_direct_sql_cannot_reassign_a_session_actor`, `tests/test_migration_037_session_actor_immutable.py` |
| Every terminal Session state refuses a new Run | §10.3 | `test_no_terminal_session_accepts_a_new_run` |
| A standalone Decision synthesizes no lifecycle records | §5.4 | `test_a_standalone_decision_creates_no_lifecycle_records` |
| A Phase 1 database survives the whole migration chain | §12 | `tests/test_phase1_migration_compatibility.py` |
| No Phase 2 path produces `PENDING`, but the value stays reserved | §7 | `test_no_phase2_path_produces_pending_but_the_value_stays_reserved` |
| `Session.actor` is never updated after insertion | §3 | `test_session_actor_is_never_updated_after_insertion` |
| An unknown project key creates nothing | §5.5 | `test_unknown_project_key_creates_nothing` |
| A bound key without a grant is still refused | §5.5 | `test_an_agent_cannot_reach_a_project_it_was_not_granted` |
| Agent reads need Project **and** ownership, non-disclosingly | §5.1 | `test_agent_reads_require_both_project_and_ownership` |
| Unknown key and missing grant are indistinguishable | §5.1 | `test_unknown_key_and_missing_grant_are_indistinguishable` |
| Operator reads span every agent and every Project | §10.6 | `test_operator_sees_every_project_and_every_agents_sessions` |
| Operator and agent read paths are structurally separate | §10.6 | `test_operator_reads_expose_no_agent_dimension` |
| Exactly one Project-key resolution path exists | §10.6 | `test_resolution_has_exactly_one_canonical_path` |
| Many keys resolve to one Project, never the reverse | §10.6 | `test_many_keys_resolve_to_one_project_but_a_key_binds_to_only_one` |
| Header alias resolves identically; conflicts are refused | §5.1 | `test_legacy_and_modern_project_headers_resolve_identically_but_must_agree` |
| Migration fails closed on historical key collisions | §10.6 | `tests/test_migration_031_project_keys.py` |
| Only two Action linkage shapes exist | §5.4 | `test_primitive_refuses_every_partial_shape`, `test_the_two_legal_shapes_are_accepted` |
| Each enforcement layer works alone | §5.4 | `test_the_check_constraint_refuses_partial_shapes_by_itself`, `test_foreign_keys_refuse_a_well_shaped_but_fictional_hierarchy`, `test_triggers_refuse_a_run_from_another_session` |
| Linkage is write-once, replay is a no-op | §5.4 | `test_action_linkage_is_write_once`, `test_decision_linkage_is_write_once` |
| A Decision cannot outrank its Action | §5.4 | `test_a_decision_cannot_claim_a_hierarchy_its_action_lacks` |
| Session and Run parentage are immutable | §5.4 | `test_session_project_is_immutable`, `test_run_parentage_is_immutable` |
| Every route answers a half-linked request alike | §5.4 | `test_every_linking_route_answers_alike_for_a_half_linked_request` |
| Mismatch is named only when both ids are authorized | §5.4 | `test_unauthorized_ids_stay_non_disclosing_while_owned_mismatch_is_named` |
| Conflicting concurrent links yield one winner | §5.4 | `test_two_conflicting_first_links_produce_exactly_one_winner` |
| Rejection evidence survives the rollback it documents | §5.4 | `test_rejection_evidence_survives_the_rollback_it_documents` |
| Persist + audit + link share one commit | §5.4 | `test_a_failure_during_linkage_rolls_back_the_action_entirely` |
| Migration 033 fails closed on shape, existence and membership | §5.4 | `tests/test_migration_033_hierarchy_invariants.py` |
| Gateway-provisioned Projects resolve on the workspace executor | §10.6 | `test_gateway_provisioned_project_is_usable_by_the_workspace_executor` |
| Project `active` → `archived`, and no edge back | §5.6 | `test_archive_transitions_once_and_replays_without_a_second_event`, `test_archived_cannot_return_to_active_at_either_layer` |
| Archiving deletes nothing and keeps history readable | §5.6 | `test_archiving_deletes_nothing_and_keeps_every_history_readable` |
| An archived Project refuses new Sessions, keeps existing ones | §5.6 | `test_an_archived_project_refuses_new_sessions_but_keeps_the_old_ones`, `test_the_archived_refusal_is_a_409_not_a_404` |
| Every new Project commits ACTIVE; `status` is unsettable | §5.6 | `test_every_new_project_is_committed_active_and_status_is_unsettable` |
| Project identity is immutable via API and direct SQL | §5.6 | `test_direct_sql_cannot_rewrite_project_identity`, `test_project_identity_becomes_structurally_immutable` |
| A no-op Project mutation emits no event | §5.6 | `test_a_no_op_update_writes_nothing_at_all`, `test_project_replays_add_no_second_event` |
| Project mutation and its audit event share one commit | §5.6 | `test_a_failed_audit_append_rolls_the_project_mutation_back` |
| `ProjectService` is the only Project writer | §5.6 | `test_project_state_is_written_only_by_the_project_service` |
| All 36 Session status pairs are classified | §7 | `test_every_ordered_status_pair_is_classified`, `test_the_matrix_is_exactly_active_to_terminal` |
| Replay is identified by key, not by resulting status | §7 | `test_the_same_terminal_status_under_a_new_key_is_refused`, `test_an_exact_replay_returns_the_record_and_emits_no_second_event` |
| The same rule applies to Run completion | §7 | `tests/test_run_completion_replay.py` |
| A record predating the evidence rule still replays | §7 | `test_a_session_completed_before_the_evidence_rule_still_replays` |
| Terminal evidence: required for failed/cancelled, 400 not 409 | §7 | `test_failed_and_cancelled_require_a_stated_reason`, `test_completed_and_expired_need_no_reason` |
| A required summary is stored and fingerprinted unstripped | §7 | `test_a_required_summary_is_stored_and_fingerprinted_unstripped` |
| COMPLETED is gated on child Runs; other terminals are not | §7 | `test_completing_a_session_is_refused_while_a_child_run_is_open`, `test_abnormal_termination_is_permitted_with_an_open_child_run` |
| The child-Run rule is consistency, not scheduling | §7 | `test_the_child_run_rule_is_consistency_not_scheduling` |
| A closed Session or Run refuses a new linked Action | §7 | `tests/test_terminal_lifecycle_link_barrier.py` |
| Linkage errors reach every route as 409, never 500 | §7 | `test_every_guarded_route_maps_linkage_errors_to_409`, `test_the_decisions_route_answers_409_when_the_lifecycle_closes_mid_request` |
| Session transition and its audit event share one commit | §7 | `test_a_failed_audit_append_rolls_the_transition_back` |
| Every lifecycle mutation has exactly one audit event | §10.9 | `tests/test_lifecycle_audit_coverage.py` |
| The event vocabulary agrees across Python and SQLite | §10.9 | `tests/test_audit_vocabulary_drift.py` |
| Migration 039 preserves every type added through 036 | §10.9 | `test_the_types_added_after_032_survive_the_rebuild` |
| Every legacy Project is inventoried, provenance not guessed | §5.6 | `tests/test_legacy_project_inventory.py` |
| All 36 Run status pairs are classified | §7 | `test_every_ordered_run_status_pair_is_classified`, `test_the_matrix_is_exactly_running_to_terminal` |
| The matrix is the sole Run enforcement path | §7 | `test_complete_run_delegates_every_transition_rule_to_the_matrix`, `test_the_guarded_update_matches_running_only` |
| A PENDING Run is readable but not completable | §7 | `test_a_pending_run_stays_readable_and_is_not_completable` |
| Run terminal evidence: required for failed/cancelled, 400 not 409 | §7 | `test_failed_and_cancelled_runs_require_a_stated_reason`, `test_succeeded_and_timed_out_need_no_reason` |
| Run duration is derived and spans whole days | §7 | `test_duration_is_null_while_running_and_derived_once_complete`, `test_a_run_longer_than_a_day_reports_its_whole_duration` |
| Concurrent same-key Run creation yields one Run and one event | §4 | `tests/test_run_creation_concurrency.py` |
| Reserved Run fields stay null on every managed writer | §7 | `tests/test_run_reserved_fields.py` |
| Migration 040 guards reserved fields and fails closed | §7 | `tests/test_migration_040_run_reserved_fields.py` |
| The `voscus.*` namespace is closed and service-validated | §7 | `tests/test_run_provenance_metadata.py` |
| Every entity identifier is unique and immutable | §7b | `tests/test_identity_contract.py`, `tests/test_migration_041_identity_and_timestamp_invariants.py` |
| Phase 1 request/decision/execution ids and idempotency keys survive the chain | §7b | `test_every_class_of_phase_1_identifier_survives_the_migration_chain`, `test_a_phase_1_database_survives_the_phase_2_migration_chain` |
| One canonical `+00:00` serialization on every response surface | §7b | `test_every_response_surface_serializes_one_canonical_form`, `test_a_legacy_space_form_row_is_normalized_on_output_and_left_alone_on_disk` |
| `started_at` and terminal timestamps cannot move; status and timestamp agree | §7b | `tests/test_timestamp_contract.py`, `tests/test_migration_041_identity_and_timestamp_invariants.py` |
| The operation ledger stays outside the timestamp contract | §7b | `test_the_operation_ledger_keeps_its_own_internally_consistent_format`, `test_the_operation_ledger_is_left_exactly_as_it_was` |
| `last_activity_at` derives only from trusted records and cannot be forged | §7b | `tests/test_last_activity.py` |
| Legacy orphans and legacy-unowned rows behave per shape | §7b | `tests/test_orphan_legacy_records.py` |
| Label values are whole-string matched, so no newline can be stored | §7 | `test_a_label_carrying_a_newline_is_refused_by_the_validator`, `test_a_label_carrying_a_newline_is_refused_over_http` |
| Failure evidence is readable on every Run body, and only FAILED carries it | §7 | `test_a_failed_run_reports_both_pieces_of_failure_evidence`, `test_no_other_terminal_status_carries_failure_evidence`, `tests/sdk/test_runs_provenance.py` |
| Provenance is outside idempotency identity, including for pre-change rows | §7 | `test_changing_only_provenance_replays_and_never_rewrites_the_stored_value`, `test_a_run_stored_with_a_pre_change_fingerprint_still_replays` |
| The SDK owns its version key and invents nothing else | §7 | `tests/sdk/test_runs_provenance.py` |
| Every terminal Run state refuses a new linked Action, **at all six writers** | §7 | Primitive: `test_no_terminal_run_state_accepts_a_new_link`, `test_the_link_primitive_refuses_a_closed_run_inside_a_transaction`. `/decisions`: `test_the_decisions_route_refuses_every_terminal_run`. Guarded filesystem/shell/git: `test_every_guarded_route_refuses_a_terminal_run_before_dispatch`. AgentRuntime: `test_the_agent_runtime_refuses_to_link_into_a_closed_run` (a real runtime through `execute`, not the link primitive). GitHub gateway: `test_the_github_gateway_refuses_to_link_into_a_run_that_closes_mid_request` (a real `GitHubGateway` over a fake provider client) |
| A failed/cancelled Run retains its partial history | §7 | `test_a_failed_or_cancelled_run_retains_every_record_made_before_it_ended` |
| Every Run outcome records one event carrying its status | §10.9 | `test_every_run_outcome_records_one_event_carrying_its_status` |
| A Run transition and its audit event share one commit | §7 | `test_a_failed_audit_append_rolls_the_run_transition_back` |

Each was verified by mutation: the guarded behavior was broken deliberately
and the named test observed to fail. A test that has never failed has not
been shown to test anything.

Still owed, and tracked in §11.1 rather than here: a lifecycle **event
coverage** test for §10.9, which the timeline endpoint depends on.

---

## 10. Resolved decisions

Five decisions were open at Phase 2 entry. Migrations are **forward-only** and
`schema_version` is frozen at `1.0`, so each is resolved here **before** any
table is written — a decision deferred past its migration costs a table
rebuild. The `sessions` table has already been rebuilt twice (026, 027).

Each decision records what was rejected, because the rejected option is the
part a future reader will otherwise re-propose.

### 10.1 Tenancy — single tenant per deployment

**Decision.** Phase 2 is **single-tenant**. No `tenant_id`, no Organization
object. **Project is the principal workspace boundary, while agent ownership
remains a separate authorization dimension for agent-facing records.**

Those are two dimensions, not one, and Project alone is **not** an isolation
boundary:

```
Project
   ├── Agent A ownership ──▶ its Sessions
   └── Agent B ownership ──▶ its Sessions
```

Two agents working in the same Project **cannot** see one another's Sessions
through the agent API — reads are scoped to (`owner_agent_id`,
`project_scope`) per §5.1. That is deliberate for agent credentials. It also
means the eventual operator and UI surfaces, which must see the whole
Project, cannot reuse the agent read path; they need their own
operator-credentialed queries scoped by Project alone.

**Rationale.** No tenant concept exists anywhere in the system today:
`VOSCUS_AGENT_KEYS` is a flat `agent_id=api_key` map scoped to one deployment,
and `docs/domain-model.md` §1 already declined an Organization object for
"no demonstrated need". One deployment serves one customer.

**Seam preserved.** Every repository method added in the service-layer work
takes an **explicit ownership scope argument**. No query may derive its scope
from ambient state — no global, no thread-local, no implicit request context.
That single rule is what allows a tenant dimension to be threaded through
later without rewriting the read layer. It is cheap to hold now and
prohibitively expensive to retrofit.

**Rejected.** A nullable `tenant_id` now — real cost across every §9–§13
query with no customer to justify it. A full Organization model — reverses a
documented Phase 1 decision and is the largest scope on offer.

**Consequences.** The checklist requirement to scope every query by tenant is
satisfied **vacuously**, and must be **re-opened before the first
multi-customer deployment** — this is a deployment-model precondition, not a
permanent answer. Cross-**project** leakage tests are still required;
cross-**tenant** tests are not.

### 10.2 Project provisioning — explicit creation, unknown scopes rejected

**Decision.** Projects are created deliberately through `POST /projects` with
a name, description, owner, metadata, and an idempotency key.
`LifecycleService._project_id` is **deleted**. An agent presenting an
unregistered `project_key` receives the same **non-disclosing 404** used
everywhere else for cross-owner reads.

**Creation is operator-credentialed.** Letting agents call `POST /projects`
would reintroduce implicit Project minting through the front door. Agents read
Projects; operators create them.

**Rationale.** Fail-closed. It makes archival meaningful — previously an
archived key simply yielded a fresh Project, so the requirement was a no-op. It
satisfies the duplicate-prevention requirement. And it removes the ability of
any authenticated agent to mint Projects by varying a header.

**Rejected.** Hardened auto-creation — keeps implicit minting as a supported
product behavior and leaves archival weak. Operator-only pre-registration with
no API — pushes all provisioning into deployment tooling and leaves the
Projects API read-only.

**Consequences.**

- **This is a breaking API change.** A first session under an unprovisioned
  key now fails where it previously succeeded. A deployment starts with no
  Projects and must provision before an agent connects.
- Existing auto-created Projects remain valid. They are identifiable by the
  name `"Agent API project scope"` and warrant a one-time inventory.
- `test_auto_project_creation_behavior_is_pinned` was **inverted** into
  `test_unknown_project_key_creates_nothing`, as its own docstring
  pre-announced.
- Archived Projects refusing new Sessions is now enforceable, and remains
  owed as §4 lifecycle work.

### 10.3 Session state set — no PAUSED, no TIMED_OUT, no UNKNOWN

**Decision.** The Session vocabulary is unchanged:
`pending` / `active` / `completed` / `failed` / `cancelled` / `expired`.
None of the three candidate states is added.

**`PAUSED` — rejected.** Nothing observes a pause. There is no session-level
heartbeat, so an idle IDE session is indistinguishable from a busy one; it is
`active` until it ends or expires. Adding `PAUSED` would also require a
`resume` transition, reopening the deliberate **no-reopen** rule
(`domain-model.md` §15.2) that exists so session history stays append-only.

**`TIMED_OUT` — rejected.** `expired` **is** the session timeout state.
Adding `TIMED_OUT` would give one fact two names.

> Note the deliberate asymmetry: Runs use `timed_out`, Sessions use `expired`,
> and both mean "ended by timeout". This is documented rather than fixed —
> renaming either costs a table rebuild under a frozen schema version, for
> cosmetic gain.

**`UNKNOWN` — rejected.** `UNKNOWN` exists at the Execution level because an
Execution dispatches a side effect whose outcome can be **genuinely
unobservable**; resolving that uncertainty is the reconciler's entire purpose.
A Session dispatches nothing. Its state is server-owned and written only by
`LifecycleService` inside a transaction. **There is no uncertainty to
represent.**

**`PENDING`** — unchanged: reserved, legal, never written (§7).

#### Open gap this decision exposes

**Nothing writes `SessionStatus.EXPIRED`.** Verified: the only `'expired'`
writers in the codebase target escalations/approvals, not sessions. A Session
whose agent crashes therefore stays `active` **indefinitely**, and the
requirement to detect stale active sessions has no mechanism behind it.

`expired` is the terminal state a **session reaper** must write. That reaper
is reliability work and is **not in scope here**. Until it exists, read
`active` as *"not known to have ended"* — **not** as *"running"*. Any UI or
metric that treats `active` as a liveness signal will be wrong.

### 10.4 `initiated_by` — a closed origin vocabulary on Action

**Decision.** `Action` gains `initiated_by`, a **closed** vocabulary:

| Value | Origin | Existing code path |
|---|---|---|
| `agent` | An agent acting through the runtime or SDK | `agent_runtime/runtime.py` |
| `operator` | A named human operator | `routes/recovery.py`, `capabilities.py` |
| `policy_system` | Policy evaluation and dispatch | `routes/decisions.py` |
| `recovery_system` | Automatic reconciliation and recovery | `reconcile.py`, `github_gateway/automatic_recovery.py` |
| `connector` | A provider connector acting on observed state | `github_gateway/service.py` |
| `external_api` | A direct API caller not using the SDK | `routes/*` |

**`initiated_by` is orthogonal to `ActorRef`/`ActorType`, and both are
stored.** `ActorRef` records **who**; `initiated_by` records **which origin
path**. Neither is derivable from the other — three distinct origins
(`policy_system`, `recovery_system`, `connector`) all present today as
`actor_type="system"`, which is exactly why the coarser field cannot answer
provenance questions.

**Rejected.** Reusing `ActorType` — too coarse, per the collision above. A
free-form string — the requirement is provenance **queryable without parsing
free-form logs**, which an open vocabulary cannot guarantee.

#### As implemented (migration 035)

`Action.initiated_by` is an optional `ActionOrigin | None` defaulting to
`None` ("origin not recorded"), persisted as a nullable `actions.initiated_by`
column whose `CHECK` enforces the six values — the authoritative store has no
reason to accept arbitrary text once the vocabulary is ratified.

**A column, not only audit metadata**, because this section's own rationale is
provenance *queryable without parsing free-form logs*, which a value living
inside `metadata_json` cannot satisfy.

**One authority.** `actions.initiated_by` is authoritative; the copy inside
`action_recorded` metadata is an immutable historical snapshot. Both are
written from the same value inside one transaction, so:

| Column | Audit snapshot | Result |
|---|---|---|
| NULL | absent / null | valid — legacy or origin unknown |
| `connector` | `connector` | valid |
| non-NULL `X` | non-NULL `Y`, `X ≠ Y` | integrity failure |
| non-NULL | absent / null | integrity failure |
| NULL | non-NULL | integrity failure |

Only the first row is a legitimate asymmetry, and only because 035 introduces
the column as NULL while historical metadata predates the field. After 035, a
value on exactly one side is corruption too — that is what a partial writer or
auditor regression looks like, and treating it as "legacy compatibility" would
let it hide indefinitely. `load_canonical_action` raises rather than picking a
winner: choosing one would launder whichever write went wrong into an answer.

**Populated only where origin is structurally certain.** The GitHub gateway and
verified-webhook paths record `connector`. The guarded filesystem/shell/git
paths deliberately stay `None`: the same normalizer serves an SDK agent and a
direct API caller, so a fixed value would record confident wrong provenance —
exactly what a closed vocabulary exists to prevent. Threading true origin from
the authenticated route is follow-up work.

The SDK cannot supply it at all: `/decisions` validates the **Phase 0 engine**
action, which rejects unknown fields as `invalid_action`. Server-side only.

#### Origin is not identity

```
Project
└── Session
    └── Run
        initiated_by = "agent-1"        <- an ACTOR ID (who started the run)
        └── Action
            initiated_by = "agent"      <- an ORIGIN CATEGORY (what kind of system)
            actor.actor_id = "agent-1"  <- the actor identity, kept separate
```

Both values above are correct simultaneously and neither is derived from the
other. Three distinct origins — `policy_system`, `recovery_system`,
`connector` — all appear as `actor_type="system"`, which is precisely why the
coarser field cannot answer provenance questions.

Never write an id into `initiated_by`. `initiated_by = "agent-123"` is invalid
and rejected at construction and by the column CHECK.

#### Naming collision — flagged, not fixed

`runs.initiated_by` **already exists and means something different**: it holds
an **actor id** (`start_run` passes `initiated_by=agent_id`), not an origin
class. After this change the same column name carries two different meanings
on two tables.

The recommended resolution is renaming `runs.initiated_by` →
`initiated_by_actor_id`. It is **deferred**: it costs a table rebuild under a
frozen schema version and has no functional urgency. Until then, read
`runs.initiated_by` as an **identity** and `actions.initiated_by` as an
**origin class**.

### 10.5 `action_relationships` — shape, direction, and cycle rules

**Decision.** One append-only table. No `UPDATE` or `DELETE` helper is added,
matching the existing `domain_store` precedent for historical records.

```
action_relationships
    relationship_id     TEXT PK
    project_id          TEXT NOT NULL      -- relationships never cross projects
    from_action_id      TEXT NOT NULL FK -> actions
    to_action_id        TEXT NOT NULL FK -> actions
    relationship_type   TEXT NOT NULL      -- CHECK against the seven below
    created_by          TEXT NOT NULL      -- provenance of the edge itself
    created_at          TEXT NOT NULL
    evidence_json       TEXT NOT NULL DEFAULT '{}'
    UNIQUE (from_action_id, to_action_id, relationship_type)
    CHECK  (from_action_id <> to_action_id)
```

The `UNIQUE` constraint satisfies duplicate prevention; the `CHECK` satisfies
self-reference prevention. Both are **DB-enforced**, not app-layer.

**Direction and multiplicity.** Direction is always `from → to`.

| Type | `from` → `to` | Multiplicity | DB enforcement |
|---|---|---|---|
| `PARENT_OF` | parent → child | child has ≤1 parent; parent has many children | `UNIQUE(to_action_id) WHERE type='PARENT_OF'` |
| `RETRY_OF` | retry → original | retry has exactly 1 original; original has many retries | `UNIQUE(from_action_id) WHERE type='RETRY_OF'` |
| `REPLACES` | replacement → replaced | 1:1, chains allowed | `UNIQUE` on both columns, partial |
| `DEPENDS_ON` | dependent → dependency | many-to-many | none |
| `DELEGATED_TO` | delegator → delegate | delegate has 1 delegator | `UNIQUE(to_action_id) WHERE type='DELEGATED_TO'` |
| `GENERATED_BY` | generated → generator | generated has 1 generator | `UNIQUE(from_action_id) WHERE type='GENERATED_BY'` |
| `CONSUMES_OUTPUT_OF` | consumer → producer | many-to-many | none |

Partial unique indexes express every multiplicity rule that is expressible,
so only the two many-to-many types rely on no constraint at all.

**Cycles. All seven types are acyclic.** Each expresses *derives from*,
*depends on*, or *supersedes* — all inherently forward-in-time. A cycle in any
of them is a defect, not a valid topology.

Cycle detection runs **per `relationship_type` subgraph**, via a recursive CTE
**inside the writing transaction**, before insert. Checking per-type rather
than over the union avoids rejecting legitimate cross-type edges that merely
restate a lineage two ways.

> **Documented limitation:** cross-type cycles are **not** detected. A cycle
> formed by mixing, say, `PARENT_OF` and `DEPENDS_ON` edges will be accepted.
> Closing that requires a union-graph walk on every insert; it is deliberately
> out of scope until a case for it exists.

**Cross-project edges are refused** at the application layer. As with the
Execution→Approval conditional rule, SQLite cannot express this cross-table
condition as a `CHECK`.

#### As implemented (migration 035) — PARENT_OF only

`action_relationships` **exists** and is the sole authoritative representation
of Action parentage. `relationship_type` currently admits exactly one value:

```
PARENT_OF   from_action_id (parent)  ->  to_action_id (child)
```

The other six types remain their own chunk. **Widening is not a one-line
edit**: SQLite cannot alter a table-level CHECK in place, so admitting them
requires an `atomic:rebuild` of this table (the 027/031/033 pattern). That is
accepted migration cost and deliberately not dodged with a relationship-type
lookup table nobody needs yet.

Four enforcement layers, each answering what the others structurally cannot:

| Layer | Guarantees |
|---|---|
| Repository (`db/action_relationships.py`) | authorization, typed errors, duplicate semantics |
| Foreign keys | the referenced Project and both Actions exist |
| CHECK / UNIQUE / partial index | no self-parent, no duplicate edge, one parent per child |
| Triggers | both Actions belong to that Project; no cycle |
| Append-only triggers | a causal assertion is history and cannot be rewritten |

**Standalone Actions cannot participate.** That is enforced by the membership
trigger requiring both Actions to be fully Phase 2 linked — **not** by
`project_id NOT NULL`, which only scopes the relationship row and proves
nothing about what the referenced Actions belong to.

**Duplicate semantics** are deterministic, because the row carries more
assertion than the edge itself:

| Request vs stored | Outcome |
|---|---|
| Identical edge, `created_by`, and canonical evidence | idempotent replay — existing relationship returned, no insert, no second audit event |
| Same child, different parent | `relationship_multiplicity_conflict` |
| Same edge, different `created_by` or evidence | `relationship_conflict`; the stored row is never rewritten |

Evidence compares **canonically** (`dumps_json`, sort-keyed), so key ordering
is never a false conflict. `created_at` is server-generated and excluded from
replay equality.

**Creation takes a position in the canonical ordering.** Unlike hierarchy
linkage — always committed alongside `action_recorded`, so that event already
fixes its place — a causal edge can be asserted long after both Actions exist.
Without its own event it would have no position at all, and timeline/replay
reconstruct ordering from `audit_log`. So one `action_relationship_recorded` is
appended **in the same transaction** as the INSERT; a failed append takes the
edge with it. The row stays authoritative state; the event is ordering
evidence, and `audit_log` does not become a second relationship store.

#### `actions.parent_action_id` is NOT added

The Phase 2 checklist proposes an `actions.parent_action_id` column. **It is
rejected.** `action_relationships` with `relationship_type = 'PARENT_OF'` is
the **single authoritative** representation of action parentage.

Storing the same edge in both places creates two truths with no tiebreaker:
when `actions.parent_action_id = A` but the `PARENT_OF` edge says `B`, no
rule says which is correct, and the timeline and the detail endpoint would
disagree about the same action.

The column does not exist today — verified — so this costs nothing to decline
and would cost a migration to undo later. If a denormalized parent is ever
needed for query performance, it must be introduced **explicitly as a cache**:
written in the same transaction as its edge, rebuildable from
`action_relationships`, and never read as authoritative. That is the same
rule §6 applies to metrics.

### 10.6 Project identity — `project_id` is the authorization subject

**Three things currently sound identical and are not.** Verified today:

| Name | What it actually is |
|---|---|
| `projects.project_id` | The immutable Voscus Project identifier (UUID) |
| `project_scope` | A **caller-supplied string**, normalized by `normalize_project_scope`, defaulting to `DEFAULT_PROJECT_SCOPE` when absent |
| `X-Voscus-Project-ID` | The HTTP header carrying **`project_scope`** — *not* a `project_id`, despite its name |

The header is the trap: it is named for one concept and carries another.
`api_project_scopes` then maps (`agent_id`, `project_scope`) → `project_id`.

**Decision.** Once Projects are first-class (§10.2), **authorization resolves
against `projects.project_id`**, which is the durable subject of every
ownership check. The caller-supplied string is demoted to what it has always
been: an **alias**, renamed `project_key` in the domain vocabulary, optional
and resolvable to exactly one `project_id`.

The wire header keeps its name for compatibility, but the documentation must
state plainly that it carries a `project_key`. A future major version should
accept `X-Voscus-Project-Key` and deprecate the misleading spelling.

**Rationale.** Leaving this blurry is cheap now and expensive the moment the
SDK, CLI, UI, and operator surfaces all touch it — four consumers each free to
guess which of three similar names is the real identifier. Resolving it while
there is one consumer costs a paragraph.

**Consequences.** Ownership columns (`sessions.project_scope`,
`runs.project_scope`) continue to store the alias for idempotency-key scoping,
which is correct — they scope *keys*, not *authority*. Authority checks join
through to `project_id`. Any new §9 repository method takes `project_id`,
never the alias.

#### As implemented (migration 031)

```
project_key ──▶ project_keys ──▶ project_id ──▶ api_project_scopes (grant)
   caller           binding          identity        agent may resolve it
```

| Table | Role |
|---|---|
| `project_keys` | `project_key` (PK) → `project_id`. **No `UNIQUE` on `project_id`** — a Project may carry several keys; a key binds to exactly one Project (D7) |
| `api_project_scopes` | Rebuilt **without** its `UNIQUE` on `project_id`, making it a pure agent→Project **grant** table. That constraint is what previously made two agents sharing a Project impossible |

`ProjectService.resolve_key_for_agent` is the **only** resolution path
(D10) — `LifecycleService._project_id` is gone. Unknown key and missing grant
raise the same error, so an agent cannot distinguish them.

**Operator reads are deployment-scoped** (D8) and live on a structurally
separate `ProjectOperatorReads` class with no agent parameter of any kind —
not a flag, not an optional `None`. An operator therefore reports a **named**
`404 project_not_found`, because Project existence is not a secret from a
caller with deployment-wide authority. Agents get the non-disclosing form.

**Upgrading is gated on D9.** Migration 031 refuses to run while any historical
`project_scope` maps to more than one `project_id`. Run
`python scripts/check_project_key_collisions.py --db <path>` first; it prints
each colliding key with every candidate Project's id, name, creator, creation
time, granted agents, and bound-record counts, and exits non-zero. Expect a
collision on `__default__` in any deployment that ran two or more agents.

### 10.7 Action linkage — the invariant, stated once

**Decision.** Recorded normatively in **§5.4**: legacy Actions may be
unlinked; every Action created within a Phase 2 Run **must** resolve to a
Project, Session, and Run. Half-linked Actions (`session_id` without
`run_id`) become invalid.

This is the only place Phase 2 tightens an existing accepted request shape.
It ships as an announced change, with the §5.4 table as the contract.

### 10.8 Schema versioning — what `1.0` actually covers

**The term is currently overloaded across two axes**, and §10.4 would be
ambiguous without settling it:

| Constant | Value | Covers |
|---|---|---|
| `domain_model.common.CURRENT_SCHEMA_VERSION` | `"1.0"` | The seven canonical domain objects |
| `engine.action_schema.SCHEMA_VERSION` | `"0.2.0"` | The Phase 0 engine action **payload** contract |

Both are persisted in columns literally named `schema_version` —
`actions.schema_version` defaults to `'0.2.0'`, `decisions.schema_version` to
`'1.0'`. **The same column name carries two different versioning axes on two
tables.** Read each in the context of its table; never compare them. `0.2.0` is
not "older than" `1.0`; they count different things.

**Erratum.** Migration 006's header comment says `schema_version` on
"actions/decisions" defaults to `'0.2.0'`, but its own SQL sets `decisions` to
`'1.0'`. **The SQL is authoritative.** The comment is left in place — an
applied historical migration is the wrong artifact to edit for prose, even
though this framework would tolerate it (`schema_migrations` stores only
`version`/`applied_at`, the runner does no content hashing, and
`ENFORCEMENT_SOURCES` excludes migrations).

#### Public names for new surfaces

Persistence column names are unchanged; this is semantic clarity at the public
boundary, not database churn.

| Public name | Persistence source | Meaning |
|---|---|---|
| `action_payload_schema_version` | `actions.schema_version` | Phase 0 engine payload contract |
| `domain_schema_version` | `decisions.schema_version` | Decision / domain-model contract |

Every new timeline, replay, or normalized-history projection uses these, via
`voscus.projection.schema_versions`, which also provides
`assert_no_ambiguous_version_field` for a projection to self-check.

**Three legacy responses are preserved, not renamed.** Approvals detail,
approval resolution, and executions each emit a bare `schema_version`
incidentally through a `**to_dict()` spread. Each carries only **one** axis, so
it is unambiguous in context; no test asserts it and `docs/api.md` never
promised it, but the SDK silently preserves unknown fields in `raw`, so
consumers cannot be enumerated and removal would be a silent break. A test pins
the current behavior so the decision is explicit rather than assumed.

**Decision on `Action.initiated_by` (§10.4): no version bump.** The freeze
policy in `domain-model.md` §2 permits additive, backward-compatible changes
within `1.x` — "a new *optional* field with a safe default" — without a major
bump. `initiated_by` qualifies: optional, defaulted, and it changes no
existing field's meaning.

That permission is **conditional**, and the conditions are mandatory. The
same change must update:

1. `schemas/v1/action.schema.json` — `initiated_by` added to `properties`,
   **not** to `required` (it is currently absent from both),
2. the `domain-model.md` §7 Action field table, and
3. the schema-drift tests.

Shipping the dataclass field without all three is a freeze-policy violation,
not a documentation lapse.

### 10.9 Timeline reconstruction — `audit_log` is the source

**Decision.** The ordered workflow timeline is reconstructed **from
`audit_log`**, never from the mutable state tables.

`sessions.status` and `runs.status` answer *what is true now*. They cannot
answer *what happened, in what order* — a Session that went
`active → failed` retains only the outcome. Reconstruction needs the
transitions themselves.

**The existing append-only audit mechanism is sufficient. No event-sourcing
architecture is required.** It already provides the three properties
reconstruction depends on:

- **Total ordering** — `rowid`, SQLite's strictly increasing insertion
  integer, which is the tiebreaker for events sharing a timestamp. This is
  what satisfies the requirement for stable ordering under equal timestamps.
- **Tamper evidence** — the `previous_hash`/`entry_hash` chain.
- **Coverage at every level** — the event vocabulary already spans
  `session_started`, `run_started`, `action_recorded`, `decision_recorded`,
  `escalation_created`/`escalation_resolved`, `execution_recorded`,
  `execution_transitioned`, `run_completed`, `session_completed`. The example
  timeline Phase 2 promises is constructible from these today.

**The obligation this creates.** Every lifecycle transition must reliably
produce exactly one immutable event. Coverage that is merely *usually* there
yields a timeline with silent holes, which is worse than no timeline because
it looks complete. A coverage test — every transition emits its event, exactly
once — is a prerequisite for `GET /sessions/{id}/timeline`, not a follow-up
to it.

Terminal outcomes are carried in event metadata rather than distinct event
types (`run_completed` covers succeeded/failed/cancelled/timed_out). The
timeline reader must read `status` from metadata, not infer it from the event
name.

**The mapping, as shipped.** Every lifecycle mutation that changes authoritative
historical state has a canonical audit position:

| Mutation | Event | Outcome carried in |
|---|---|---|
| Project created | `project_created` | — |
| Project updated | `project_updated` | `metadata.changed_fields` (names only) |
| Project archived | `project_archived` | `metadata.old_status` / `new_status` |
| Session started | `session_started` | — |
| Session completed / failed / cancelled / expired | `session_completed` | `metadata.status` |
| Run started | `run_started` | — |
| Run terminal (any of four) | `run_completed` | `metadata.status` |

`project_updated` carries changed field **names**, never their values: the row
already holds the new state, and audit is ordering evidence rather than a second
Project store.

This obligation is now discharged — `tests/test_lifecycle_audit_coverage.py`
proves each mutation emits exactly one event and that a replay emits none, which
is the prerequisite §11.1 named.

---

## 11. Remaining work

Resolved above: tenancy, Project provisioning, the Session state set,
`initiated_by`, the relationship graph, Project identity, the linkage
invariant, schema versioning, and the timeline source. The schema work is
unblocked.

### 11.1 Required before Phase 2 can be called complete

| Item | Why it cannot slip |
|---|---|
| **Session reaper writing `expired`** | Without it Sessions live forever, and stale-session detection, duration metrics, terminal outcomes, restart recovery, and reconstruction are all unreliable. `active` is not a liveness signal until this exists (§10.3). Phase 2 must not be declared complete without it |
| ~~**Lifecycle event coverage test**~~ — **DONE** | §10.9. `tests/test_lifecycle_audit_coverage.py` maps every lifecycle mutation to exactly one event and proves replays add none; `tests/test_audit_vocabulary_drift.py` keeps the vocabulary consistent across Python and SQLite. The timeline endpoint is unblocked |

### 11.2 Deferred beyond Phase 2

| Item | Why deferred |
|---|---|
| Renaming `runs.initiated_by` → `initiated_by_actor_id` | §10.4 — costs a table rebuild, no functional urgency |
| Cross-type relationship cycle detection | §10.5 — no demonstrated case |
| Re-opening tenancy | §10.1 — a deployment-model precondition, required before the first multi-customer deployment |

---

## 12. Phase 1 compatibility manifest

"Phase 1 still works" is an unbounded promise. This table is the bounded one: it
enumerates the Phase 1 surfaces Phase 2 deliberately preserved, the one it
deliberately tightened, and the executable proof for each. **A surface absent
from this table is out of scope, not implicitly guaranteed.**

| Phase 1 surface | Decision | Evidence |
|---|---|---|
| `POST /decisions` with no `session_id`/`run_id` | Preserved | `test_route_accepts_standalone_and_fully_linked_only`, `test_a_standalone_decision_creates_no_lifecycle_records` |
| `session_id` **or** `run_id` alone | **Tightened** to `409 incomplete_hierarchy` (§5.4) — announced, not compatible | `test_route_accepts_standalone_and_fully_linked_only` |
| Standalone Action, persisted shape | Preserved | `test_phase_one_standalone_actions_are_untouched` |
| Standalone Action, read path | Preserved (`load_canonical_action`) | `test_phase_1_records_are_still_readable_through_their_production_readers` |
| Decision read path | Preserved (`load_decision`) | same |
| Approval read path | Preserved (`load_approval`, `compose_approval_detail`) | same |
| Execution read path | Preserved (`load_execution`, `ExecutionService.get_execution`) | same |
| `GET /approvals/{id}`, `GET /executions/{id}` over a migrated DB | Preserved | `test_phase_1_records_are_still_readable_over_http` |
| Audit history and hash chain | Preserved | `test_a_phase_1_database_survives_the_phase_2_migration_chain` |
| SDK decision call omitting Session/Run | Preserved — the request body carries `action` alone | `tests/sdk/test_workflow_decisions.py::test_request_decision_builds_post_decisions_and_parses` |
| A serialized Action with no `initiated_by` | Preserved — optional, never required | `tests/test_action_origin.py::test_an_action_dict_without_the_key_still_deserializes` |
| Bare `schema_version` in approvals/executions responses | Preserved | `tests/test_schema_version_axes.py::test_domain_to_dict_still_emits_the_bare_field` |
| Re-asserting a terminal status under a **new** idempotency key | **Tightened** to `409` (§7) — announced, not compatible. An exact replay on the original key is unchanged | `test_the_same_terminal_status_under_a_new_key_is_refused`, `tests/test_run_completion_replay.py` |
| `POST /sessions` replay after the agent's grant is revoked | **Tightened** to `404` (§5.1) — authorization is now resolved before the replay lookup, matching the other three lifecycle methods | `test_a_replay_after_the_grant_is_revoked_is_refused` |
| Completing a Session with a child Run still open | **Tightened** to `409` for `completed` only (§7) — announced, not compatible | `test_completing_a_session_is_refused_while_a_child_run_is_open` |
| `failed` / `cancelled` Session completion with no summary | **Tightened** to `400` (§7) — announced, not compatible | `test_failed_and_cancelled_require_a_stated_reason` |
| Completing a **PENDING** Run | **Tightened** to `409` (§7) — announced, not compatible. The guarded UPDATE previously matched `status IN ('pending','running')` | `test_a_pending_run_stays_readable_and_is_not_completable` |
| `failed` / `cancelled` Run completion with no summary | **Tightened** to `400` (§7) — announced, not compatible | `test_failed_and_cancelled_runs_require_a_stated_reason` |
| Unknown `voscus.*` Run metadata key | **Tightened** to `400` (§7) — the namespace is closed; previously stored silently | `test_an_unrecognised_reserved_key_is_refused` |
| A `voscus.framework` / `voscus.environment` label containing a newline | **Tightened** to `400` — a defect fix. The rule was spelled `^[a-z0-9._-]+$` with `.match()`, and `$` also matches before a *trailing* newline, so `"ci
"` was stored in a field documented as safe to render unescaped. Embedded and leading newlines were already refused; only the trailing case was open | `test_a_label_carrying_a_newline_is_refused_over_http` |
| Run response body — **all three** of `POST /sessions/{id}/runs`, `GET /runs/{id}` and `PATCH /runs/{id}` | **Extended** — every one returns `_run_body`, so all three gain `duration_seconds` (derived) plus `failure_code` and `failure_summary` (stored). Additive; no field changes meaning | `test_duration_is_null_while_running_and_derived_once_complete`, `test_a_failed_run_reports_both_pieces_of_failure_evidence`, `test_the_run_creation_response_carries_the_failure_fields_as_null` |
| SDK `runs.start()` request metadata | **Extended** — also sends `voscus.sdk_version`, excluded from the creation fingerprint so retries across an SDK upgrade still replay | `tests/sdk/test_runs_provenance.py`, `test_changing_only_provenance_replays_and_never_rewrites_the_stored_value` |
| Approval / operator timestamp serialization | **Changed** — `GET /approvals`, `GET /approvals/{id}` and `GET /projects/{id}/sessions` emitted stored values with no timezone offset; now canonical `+00:00`. Stored data untouched | `test_every_response_surface_serializes_one_canonical_form` |
| Session / Run response bodies | **Extended** — every body gains `last_activity_at` (derived, additive) | `tests/test_last_activity.py` |
| Rewriting an identifier, `created_at`, or `started_at` by direct SQL | **Tightened** — refused by migration 041. No production writer did this | `tests/test_identity_contract.py`, `tests/test_timestamp_contract.py` |
| A terminal status without its terminal timestamp (or vice versa) | **Tightened** — refused on INSERT and UPDATE; the migration fails closed if existing rows violate it | `tests/test_migration_041_identity_and_timestamp_invariants.py` |
| `GET /approvals` cursor token format | **Changed** — now `v1.<payload>.<signature>`: versioned, HMAC-signed, and bound to query kind, scope and normalized filters. The previous unversioned `base64("{created_at}\|{escalation_id}")` token is refused with `400`. Announced, not compatible | `tests/test_approvals_cursor.py::test_the_pre_chunk_c_bare_token_is_refused`, `::test_a_cursor_replayed_under_different_filters_is_refused` |
| `GET /approvals` without `VOSCUS_CURSOR_SIGNING_KEY` | **Changed** — the endpoint is cursor-only, so an unset key is `503 cursor_signing_unavailable`. **Requires a deployment configuration change.** Failing closed beats serving a page whose `next_cursor` is null, which a client cannot distinguish from "no more results" | `tests/test_approvals_cursor.py::test_the_endpoint_fails_closed_without_a_signing_key` |
| Approval expiry on a read path | **Changed** — `GET /approvals` and `GET /approvals/{id}` no longer expire a due approval by writing to it. `status` is projected instead. Materialization moved to the authorized mutation paths, where it already ran independently | `tests/test_approvals_expiration.py::test_a_detail_read_of_a_due_approval_writes_nothing`, `::test_resolving_a_due_approval_materializes_exactly_one_event` |
| `status` on an approval body | **Changed** — a due-but-unrecorded approval now reads `expired` on both surfaces rather than the stale stored `pending`. The filter predicate and the response body share one projection, so they cannot disagree | `tests/test_approvals_expiration.py::test_the_list_and_detail_surfaces_report_the_same_status` |
| `GET /projects` and `GET /projects/{id}/sessions` pagination | **Extended** — `limit`/`offset` unchanged and frozen; `pagination=cursor` adds keyset pagination. `offset` combined with cursor mode is `400 conflicting_pagination`. The envelope and page semantics of a bare request are unchanged | `tests/test_projects_dual_mode.py::test_a_bare_request_is_unchanged_legacy_offset_mode`, `::test_offset_combined_with_cursor_mode_is_refused` |
| Operator Project/Session list **ordering** | **Changed** — both reads now order by the normalized instant rather than the raw column. Text order put a space-separated 14:00 before an ISO 13:00, so a Project containing both stored shapes was ordered wrongly; it also made the two pagination modes disagree within a millisecond. Announced, and a correctness fix | `tests/test_projects_dual_mode.py::test_both_modes_return_the_same_projects_in_the_same_order` |
| `GET /projects` entries and query count | **Extended/improved** — list entries add derived `session_count`, `run_count`, and `action_count`; the page, keys, and counts each use one batched statement, so cost stays fixed in both pagination modes | `tests/test_projects_query_counts.py`, `tests/test_projects_query_plans.py` |
| `GET /projects` query errors | **Corrected** — cursor page-size errors are `invalid_pagination`, oversized cursors are `invalid_cursor`, refused filters are `unsupported_filter`, and offset mode refuses Project filters instead of ignoring them. Existing codes are not renamed | `tests/test_projects_dual_mode.py`, `tests/test_projects_list_contract.py` |
| Agent list endpoints (`GET /sessions`, `/runs`, `/sessions/{id}/runs`, `/actions`) | **Added** — cursor-only, agent+Project scoped, non-disclosing | `tests/test_agent_list_reads.py`, `tests/test_action_queries.py` |
| Operator list/detail endpoints (`GET /projects/{id}/runs`, `/actions`, `/sessions/{sid}`, `/runs/{rid}`) | **Added** — Project-scoped, no agent parameter on the read class | `tests/test_operator_list_reads.py` |
| `parent_of` / `children_of` signatures | **Tightened** — both now require canonical `project_id`. Neither had a caller outside its module | `tests/test_action_relationships.py::test_every_public_relationship_read_requires_a_project_scope` |
| `ProjectOperatorReads.project_keys_for` | **Added**, keyword-only scope, matching the module's stated rule that every method takes its scope as an explicit keyword | `tests/test_operator_list_reads.py::test_every_operator_read_requires_a_project_scope` |
| Action-ownership predicate on the executions routes | **Moved** into `ExecutionService.load_owned_action`. The 404 (`action_not_found`) vs 403 (`agent_id_mismatch`) split is preserved deliberately — this surface is disclosing where the lifecycle reads are not | `tests/test_executions_route.py`, `tests/sdk/test_retries.py` |
| `GET /recovery/operations` query cost | **Improved** — the list no longer re-resolves each row through a full ledger re-scan. Per-row link validation is unchanged and remains per-row | `tests/test_recovery_routes.py::test_the_recovery_listing_scans_each_ledger_once` |
| SDK `approvals.list_page()` | **Added** — returns a `Page` carrying `next_cursor`. `list()` keeps its bare-list signature unchanged | `tests/sdk/test_pagination.py` |
| `voscus.domain.risk` | **Added** — one fail-closed risk decoder shared by `DatabaseService` and the read model, replacing two private copies | `tests/test_overall_risk.py` |
| Phase 1 orphans and legacy-unowned rows | Preserved — readable exactly as before, never auto-linked, no Project fabricated | `tests/test_orphan_legacy_records.py` |
| A Run created before provenance exclusion | Preserved — its exact retry still replays via the normalized stored-intent comparison | `test_a_run_stored_with_a_pre_change_fingerprint_still_replays` |
| Reserved Run fields on historical **ownerless** rows | Preserved — values kept, readable via `domain_store.load_run`; migration 040 scopes its guards to managed Runs | `test_an_ownerless_historical_run_keeps_its_values_and_stays_loadable` |

Two kinds of evidence are required for the record types, because neither implies
the other: **row survival** (ids, columns and the hash chain byte-preserved
across 026→037) and **read paths** (the shipped production reader still consumes
the row). A reader that grew a Phase 2 hierarchy assumption would leave every
byte-identity assertion green while the historical record became unreadable.
