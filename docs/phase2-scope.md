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

Scheduling limits, fairness, quotas, backpressure, and DAG orchestration are
**not** Phase 2 concerns. Nothing in this section should be read as a
commitment to bound concurrency.

---

## 5. Ownership

This section is normative for all four surfaces. It consolidates rules
previously spread across `docs/api.md`, `docs/cli.md`, and route code.

### 5.1 API

Ownership is the pair (`owner_agent_id`, `project_scope`), assigned by the
server from the authenticated credential and the optional
`X-Voscus-Project-ID` header. Caller-supplied ids, ownership, timestamps, and
lifecycle state are **rejected, not ignored**.

Reads are scoped to the same pair. A cross-agent or cross-project lookup
returns the same **non-disclosing 404** as a missing record — never a 403,
which would confirm existence. Proven by
`test_agent_and_project_ownership_are_non_disclosing`.

### 5.2 SDK

**The SDK inherits API ownership exactly and adds no ownership semantics of
its own.** It is an HTTP client over the same routes; `project_id` passed to
an SDK method becomes the `X-Voscus-Project-ID` header and nothing more. An
SDK caller cannot reach a record an equivalent raw HTTP caller could not.
There is no client-side ownership cache, no local identity, and no
credential the API does not also see.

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
terminal Session or Run is refused. `run_id` **requires** `session_id`; a
`run_id` alone is a `400`. Linkage is written in the same transaction as the
governed record, so a linked action cannot exist with a dangling parent.

### 5.5 Open hardening decision — automatic Project creation

**This is flagged, not ratified.** `LifecycleService._project_id` currently
**auto-creates** a Project on first use of an unrecognized
(`agent_id`, `project_scope`) pair, with the hardcoded name
`"Agent API project scope"` and `created_by` set to the agent id.

Consequences as they stand today: any authenticated agent can mint Projects
implicitly by varying a header; Projects so created have no meaningful name,
no description, no human owner, and no idempotency key; and the requirement
to prevent new Sessions under archived Projects has no effect, because an
archived scope simply yields a fresh Project.

Phase 2 does **not** endorse this behavior by documenting it. Resolution is
deferred to the Projects API work, which must decide between explicit Project
creation with an idempotency key, or a provisioning step that pre-registers
scopes. Until then, treat auto-created Projects as an implementation
artifact, not a product feature.

---

## 6. Sources of truth

| Fact | Authoritative store | Notes |
|---|---|---|
| Session state | `sessions` table, written **only** through `LifecycleService` | Single writer; every transition inside `immediate_transaction`; caller-supplied state rejected |
| Run state | `runs` table, written **only** through `LifecycleService` | Same discipline |
| Governance records | `actions`, `decisions`, `escalations`/approvals, `executions` | `decisions` is the authoritative live decision record (`docs/database.md`); `ExecutionService` is the sole execution state machine |
| Audit history | `audit_log` | Append-only, hash-chained; never a derived view |
| Metrics | **none — derived** | See below |

**Metrics are derived from durable records.** Phase 2 introduces no
authoritative metrics store. Any counter, rollup, or summary is computed from
the governance records above.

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

They are deliberately **not removed** here. Narrowing a `CHECK` constraint
means another table rebuild under a frozen schema version, which is a
migration decision, not a documentation one.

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

## 9. Guarantees requiring test coverage

Per this repository's rule that a security- or contract-sensitive behavior
must be **both documented and enforced by tests**, the following claims are
documented here and are **not yet covered**. They are owed a follow-up
change:

| Claim | Section | Status |
|---|---|---|
| Multiple Runs may be RUNNING concurrently in one Session | §4 | **untested** |
| No Phase 2 path produces `PENDING` for a Run or Session | §7 | **untested** |
| `Session.actor` is never updated after insertion | §3 | **untested** |
| Auto-Project creation behavior is pinned pending its resolution | §5.5 | **untested** |

Already covered in `tests/test_lifecycle_routes.py`: concurrent idempotency
collapse, non-disclosing cross-owner reads, terminal-session run refusal, and
atomic decision linkage.
