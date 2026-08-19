# Voscus Execution State Machine

Status: implemented (Phase 1). Authoritative implementation:
`src/voscus/db/execution_service.py` (`ExecutionService`), the transition matrix
in `src/voscus/domain_model/execution_transitions.py`, the record model in
`src/voscus/domain_model/execution.py`, and the authorization mapping in
`src/voscus/domain_model/relationships.py`.

## 1. Purpose

The execution state machine is the single internal authority for the lifecycle
of a Voscus **Execution** — the record of an actual attempt to carry out an
authorized Action. It prevents invalid state changes, enforces authorization
before any external side effect, blocks denied/unapproved actions, supports
timeout and unknown-result reconciliation, and makes retries create new records
rather than resetting old ones. It is the backend the execution HTTP API
(`src/voscus/routes/executions.py`, live) and the Python SDK execution resource
call today, and that guarded executors will call in future — they must all call
this one service and never introduce a second state machine.

Side-effect **bypass** prevention is complete only once filesystem, shell, Git,
and GitHub access route exclusively through the trusted execution paths this
service fronts — that routing is out of scope here.

## 2. Separation of Decision, Approval, and Execution

Three distinct records, three distinct vocabularies — never merged:

| Record | States | Owns |
|---|---|---|
| **Decision** | `ALLOW` / `WARN` / `ESCALATE` / `BLOCK` (engine outcome; immutable) | The deterministic engine's verdict + risk/reason-codes/evidence |
| **Approval** | `PENDING` / `APPROVED` / `REJECTED` / `EXPIRED` / `CANCELLED` | A reviewer's response to an ESCALATE Decision |
| **Execution** | `PENDING` / `AUTHORIZED` / `EXECUTING` / `SUCCEEDED` / `FAILED` / `CANCELLED` / `TIMED_OUT` / `UNKNOWN` | The attempt to carry the Action out |

The execution layer does **not** consume the four-valued engine vocabulary. It
consumes a derived, three-valued **AuthorizationDisposition**
(`ALLOW` / `ESCALATE` / `DENY`):

```
ALLOW    -> ALLOW      (execute automatically; no Approval)
WARN     -> ALLOW      (execute automatically; warnings/reason codes/evidence
                        stay attached to the immutable Decision and audit trail)
ESCALATE -> ESCALATE   (execute only with a matching, APPROVED, unexpired Approval)
BLOCK    -> DENY        (never authorized to execute)
```

`REQUIRE_APPROVAL` is not used anywhere (removed in Phase 0 migration 003).

## 3. State definitions

- **PENDING** — the record exists; authorization/pre-execution validation not
  complete. No external side effect may occur. Only `created_at` is set among
  lifecycle timestamps.
- **AUTHORIZED** — Voscus confirmed the Action may execute (see §7). Sets
  `authorized_at`. Does not mean the external operation has started.
- **EXECUTING** — the trusted executor has begun the external operation. Sets
  `started_at`.
- **SUCCEEDED** — the executor positively confirmed success. Sets `completed_at`
  + a safe `result_summary`/`result_reference`. Never inferred from lack of
  error, submission alone, a timeout, or a lost response.
- **FAILED** — the executor positively confirmed failure. Sets `completed_at` +
  `failure_code`/`failure_summary` (no secrets, no raw connector dumps).
- **CANCELLED** — intentionally stopped before success/failure. Sets
  `completed_at`, `cancelled_at`, and `cancellation_reason`. Never resumed — a
  retry is a new Execution.
- **TIMED_OUT** — exceeded its deadline without a conclusive result. Sets
  `timed_out_at`. A timeout does not prove failure. Reconcilable.
- **UNKNOWN** — Voscus cannot determine the external outcome. Sets `unknown_at`.
  Never treated as success. Reconcilable.

Terminal: `SUCCEEDED`, `FAILED`, `CANCELLED`. Reconciliation (unresolved,
resolvable): `TIMED_OUT`, `UNKNOWN`.

## 4. Transition diagram

```mermaid
stateDiagram-v2
    [*] --> PENDING

    PENDING --> AUTHORIZED
    PENDING --> FAILED
    PENDING --> CANCELLED

    AUTHORIZED --> EXECUTING
    AUTHORIZED --> FAILED
    AUTHORIZED --> CANCELLED

    EXECUTING --> SUCCEEDED
    EXECUTING --> FAILED
    EXECUTING --> CANCELLED
    EXECUTING --> TIMED_OUT
    EXECUTING --> UNKNOWN

    TIMED_OUT --> SUCCEEDED
    TIMED_OUT --> FAILED
    TIMED_OUT --> UNKNOWN

    UNKNOWN --> SUCCEEDED
    UNKNOWN --> FAILED

    SUCCEEDED --> [*]
    FAILED --> [*]
    CANCELLED --> [*]
```

## 5. Transition table & the one-operation-per-edge rule

**Sole ownership:** `ExecutionService` is the only component that changes
`executions.status`. Every valid transition has exactly one authoritative public
operation. No controller, connector, SDK, guarded executor, or `domain_store`
helper writes the status directly.

| From | To | Service operation |
|---|---|---|
| — | PENDING | `create_execution` |
| PENDING | AUTHORIZED | `authorize_execution` |
| PENDING | FAILED | `fail_execution` |
| PENDING | CANCELLED | `cancel_execution` |
| AUTHORIZED | EXECUTING | `start_execution` |
| AUTHORIZED | CANCELLED | `cancel_execution` (or `start_execution` on expired approval) |
| AUTHORIZED | FAILED | `fail_execution` |
| EXECUTING | SUCCEEDED | `complete_execution` |
| EXECUTING | FAILED | `fail_execution` |
| EXECUTING | CANCELLED | `confirm_execution_cancelled` (requires executor confirmation) |
| EXECUTING | TIMED_OUT | `mark_execution_timed_out` |
| EXECUTING | UNKNOWN | `mark_execution_unknown` |
| TIMED_OUT | SUCCEEDED/FAILED/UNKNOWN | `reconcile_execution` |
| UNKNOWN | SUCCEEDED/FAILED | `reconcile_execution` |
| — | new PENDING retry | `create_retry` |

## 6. Forbidden transitions

Everything not in §5 is rejected with `ExecutionTransitionError`. Notable:

- **No `AUTHORIZED -> TIMED_OUT`** — timeout uncertainty exists only after
  execution begins.
- **No `EXECUTING -> CANCELLED` by local request alone** — `cancel_execution`
  refuses an EXECUTING record; a dispatched operation can be cancelled only via
  `confirm_execution_cancelled(confirmed_by_executor=True)`, or moved to
  `UNKNOWN`. Without positive confirmation the external effect cannot be ruled
  out.
- **No transition out of a terminal state** — `SUCCEEDED`/`FAILED`/`CANCELLED`
  are final.
- **No self-transition** — `UNKNOWN` staying `UNKNOWN` on an unresolved
  reconciliation is a status-preserving update, not a matrix transition (§10).

## 7. Authorization rules (PENDING -> AUTHORIZED)

All must hold or authorization fails:

1. The referenced Action and Decision exist.
2. `Decision.action_id == Execution.action_id`.
3. Where set, `project_id`/`session_id`/`run_id` agree between the Execution and
   its Decision (reject cross-project/session/run).
4. By disposition:
   - **DENY** — never authorized (`execution_not_authorized`).
   - **ALLOW** — authorized without an Approval; the Execution must **not** carry
     an `approval_id`.
   - **ESCALATE** — authorized only with an Approval that is `APPROVED`, not
     expired, and references the same action + decision. Missing/pending/rejected
     /cancelled Approval → `approval_required`; expired → `approval_expired`.

Once authorized, the referenced Action, Decision, Approval, policy version, and
engine version are the immutable authorization basis — a changed Action requires
a new Action, Decision, Approval (where required), and Execution.

### An Approval is a single-use execution authorization

**An Approval is not a reusable permit.** It authorizes **at most one** Execution,
ever, across every supported path: the raw HTTP API, the shipped SDK,
`AgentRuntime`, the GitHub gateway, and the guarded filesystem/shell/Git
executors. Spending it is part of authorizing, not a separate bookkeeping step.

For an ESCALATE Decision, `PENDING -> AUTHORIZED` performs all of the following
in **one database transaction**:

1. verify the Approval's linkage to the Decision, Action, and project;
2. require `status = APPROVED` with an authenticated reviewer
   (`identity_source = 'api_authenticated'` — a self-asserted reviewer string is
   recorded but refused);
3. enforce policy-version binding, conditions, expiry, and supersession;
4. require the Approval to be **unconsumed**;
5. bind `escalations.authorization_execution_id` to that one Execution and set
   `authorization_consumed_at`;
6. transition that same Execution `PENDING -> AUTHORIZED`.

If any step fails, **all of them roll back**: the Approval stays unspent and the
Execution stays `PENDING`. A single `execution_transition_rejected` audit event
records the refusal, with the stable error code as its `reason_code`.

Consumption happens **before** the status change, so the database can verify the
binding as it is written (see below). Concurrent callers are serialized with
`BEGIN IMMEDIATE`, so exactly one wins and the other receives a typed
`approval_already_consumed` conflict — never `database is locked`.

**Re-authorizing the winner is idempotent**, but only when the whole binding is
still consistent: the Approval must name that very Execution and the Execution
must still be `AUTHORIZED`. Once it is `EXECUTING` or terminal the transition
matrix answers instead (`invalid_execution_transition`) — a successful "replay"
after dispatch would tell a caller its work was freshly authorized when it may
already have run.

A **second** Execution presenting the same Approval receives **409
`approval_already_consumed`**, remains `PENDING`, and can neither claim a lease
nor start.

Authorizations performed through the HTTP API record an
`api_authorization_<uuid>` identifier rather than a `cap_<uuid>` connector
capability, because that API mints no bearer token. Such an authorization can
never be re-minted into a capability.

#### Enforced in the database too

Migration 030 adds four triggers so the invariant holds even against direct SQL:

- an Execution whose **Decision** is `ESCALATE` cannot be inserted with, or
  updated into, `authorized` or `executing` unless its Approval names that
  Execution and is consumed. ESCALATE is derived from the Decision, so clearing
  `approval_id` is not an escape;
- an Execution's `action_id`, `decision_id`, and `approval_id` are immutable once
  it leaves `PENDING`;
- a consumed Approval authorization is frozen outright, so it cannot be cleared
  and re-pointed at a second Execution.

Same-status writes (lease claims, heartbeats, reconciliation timestamps) are
unaffected; only *entry* into an authority-bearing state is checked.

### Dispatch expiration re-check (AUTHORIZED -> EXECUTING)

An approved Approval is immutable after response, so only its **expiration** is
re-checked immediately before dispatch. If it expired after authorization,
`start_execution` transitions the Execution to **CANCELLED** with reason
`approval_expired_before_dispatch` instead of starting it.

### Durable dispatch ownership and deadlines

Migration 025 adds a lease owner, lease expiry, heartbeat timestamp, monotonic
fencing token, and absolute execution deadline to every Execution. The governed
`AgentRuntime` and GitHub gateway paths claim an `AUTHORIZED` execution before
connector dispatch and pass the returned `ExecutionLease` to `start_execution`
and every normal terminal transition.

- A live lease excludes a different worker. An expired `AUTHORIZED` lease may
  be taken over with an incremented fencing token because dispatch has not
  started.
- An expired `EXECUTING` lease is never reclaimed or redispatched. The claimant
  receives `execution_outcome_unknown`; the reconciler later moves the row to
  `UNKNOWN` for evidence-based recovery.
- `heartbeat_execution` extends only the current owner/token and never beyond
  the absolute deadline. A stale token, expired lease, or elapsed deadline
  cannot start or finalize an execution.
- A past-deadline `AUTHORIZED` execution is cancelled by reconciliation with
  `execution_deadline_elapsed`. A stranded `EXECUTING` execution is quarantined
  as `UNKNOWN`, never guessed to have failed.
- Terminal transitions clear the active owner and lease expiry while retaining
  the fencing token, last heartbeat, and deadline as durable diagnostic state.

These primitives are enforced by both in-process governed dispatch and the
authenticated remote-worker API. A remote worker claims through
`POST /executions/{id}/lease`, renews through `/lease/heartbeat`, and supplies
the owner/token reference to `start` and every post-dispatch terminal report.
The server reloads expiry/deadline timestamps; callers cannot assert them.
For file-backed databases, AgentRuntime automatically renews both the execution
and outer operation ledger while a synchronous connector is active; the GitHub
gateway likewise renews the execution and gateway ledger during provider I/O.
Renewal uses a separate connection created inside the heartbeat thread and is
stopped before terminal persistence. A lost heartbeat quarantines the outcome
as `UNKNOWN`. External SDK workers remain responsible for calling `heartbeat()`
during their own long-running work because the server cannot observe that work's
lifetime.

## 8. Retry rules

`create_retry` creates a **new PENDING Execution** only from `FAILED` or
`CANCELLED` (refuses `SUCCEEDED`/`TIMED_OUT`/`UNKNOWN` — reconcile uncertain
outcomes first). It sets `retry_of_execution_id` and increments
`attempt_number`. For an **ESCALATE** disposition, the existing Decision and
Approval may be reused only while the Approval is still fully authorizable **and
unspent** — verified before the retry row is inserted, so a retry that could
never be authorized is never created. Because authorizing an Execution consumes
its Approval, this means in practice:

| Parent state | Approval | Retry |
| --- | --- | --- |
| `FAILED` (it ran) | consumed by the parent | `reauthorization_required` |
| `CANCELLED` after authorization | consumed by the parent | `reauthorization_required` |
| `CANCELLED` while still `PENDING` | never consumed | permitted, while still valid |

Anything else that would make the Approval unusable — expired, superseded,
rejected, cancelled, unauthenticated provenance, unverifiable conditions, or a
policy version that no longer matches — also yields `reauthorization_required`.
The retry route resolves the active policy version to check that binding, but
**only when the parent Decision is ESCALATE** — that is the only case whose
retry reuses an Approval. If no policy is loaded such a retry fails closed
rather than skipping the check. An ALLOW/WARN retry binds no Approval, so it
never resolves the policy provider and keeps working through a policy outage.

After `reauthorization_required`, re-evaluate the Action to obtain a **new
Decision** and (if it escalates) a **new Approval**, then create a **new root
Execution** under that new Decision. Do not attach the fresh Approval to the old
retry lineage: that keeps one root per Decision and one Approval per Execution
simultaneously true. `create_retry` never creates
Decisions or Approvals and never adds another Approval to the original Decision —
on `reauthorization_required` the caller re-routes the Action through normal
policy evaluation to produce a new Decision (and, if it escalates, a new Approval
bound to that new Decision) before creating a fresh Execution. This task does not
introduce multiple Approvals per Decision.

Retry lineage is linear: each Execution may have at most one direct retry child.
Replaying the same child request with the same idempotency key returns that child;
using a different key cannot branch the chain and returns
`execution_attempt_conflict`.

## 9. Timeout & unknown semantics

`TIMED_OUT` and `UNKNOWN` are unresolved, not failures, and never success. A
timed-out operation may still have completed, failed, remained in progress, or
never started; an unknown outcome means Voscus cannot currently determine it.
Both may be resolved only via reconciliation.

## 10. Reconciliation

`reconcile_execution` inspects a `TIMED_OUT`/`UNKNOWN` Execution against a
trusted connector result lookup and records the observed outcome. It **never
resends the Action** — it checks result state only. Outcomes:

- confirmed success/failure → `SUCCEEDED`/`FAILED`;
- `TIMED_OUT` still indeterminate → `UNKNOWN`;
- already `UNKNOWN` and still unresolved → status left unchanged, and an
  `execution_reconciliation_attempted` audit event is appended.

Every attempt (resolved or not) updates `last_reconciliation_attempt_at`, so
repeated attempts do not lose history.

## 11. Idempotency

Every new Decision and Execution attempt requires a printable ASCII idempotency
key of at most 256 characters. Execution-key uniqueness is scoped to
`(project_id, idempotency_key)`, enforced by a composite partial-unique index
(`COALESCE(project_id, '')` so project-less executions still dedupe). Migration
029 leaves historical NULL-key rows readable but a database trigger rejects new
NULL or blank keys. The server computes a
**request fingerprint** — SHA-256 over a canonical, sorted, compact JSON of an
operation discriminator plus the semantic request fields (`action_id`,
`decision_id`, `approval_id`, `project_id`, `session_id`, `run_id`,
`executor_type`, `executor_id`; retry fingerprints also include
`retry_of_execution_id`). The fingerprint is **never a caller input** — it is not
a parameter of any typed service method, and an untyped create-request boundary
rejects a supplied `request_fingerprint` as an unsupported field
(`reject_server_owned_execution_fields`).

Creation inserts, then on a unique-constraint `IntegrityError` looks up
`(project_id, idempotency_key)`: **only if a matching row exists** is it an
idempotency collision — equal fingerprint returns the existing Execution
(replay); a different fingerprint raises `idempotency_conflict`. An
`IntegrityError` with no matching key row is unrelated (FK/CHECK/PK/other) and is
re-raised unchanged, never masked as an idempotency response.

Two further partial-unique indexes enforce logical attempt identity independent
of caller keys: one root Execution per Decision, and one direct child per retry
parent. Thus changing a key cannot create a second dispatchable copy of the same
attempt; the loser receives `execution_attempt_conflict`.

## 12. Concurrency

Every transition is a compare-and-swap: `UPDATE executions SET status = ?, ...
WHERE execution_id = ? AND status = ?` (the expected current status). A losing
racer matches zero rows; the service then reloads to distinguish a **missing**
execution (`execution_not_found`) from a **stale/concurrent** one
(`invalid_execution_transition`). No process-local locks are used — this is the
same conditional-UPDATE pattern Phase 0 established for approval resolution.

For governed dispatch, the compare-and-swap additionally matches
`lease_owner`, `fencing_token`, a live `lease_expires_at`, and an unelapsed
`execution_deadline_at`. This prevents a replaced or delayed worker from
starting or recording a terminal result after losing ownership. Claim and
heartbeat state is durable, but dedicated claim/heartbeat audit event types and
a periodic heartbeat loop for long-running connector calls remain follow-up
work; transition success and stale-lease rejection continue through the normal
execution audit vocabulary.

## 13. Audit events

New `audit_log.event_type` values (migration 009): `execution_recorded`,
`execution_transitioned`, `execution_transition_rejected`,
`execution_reconciliation_attempted`. Accepted transitions update the row and
append their audit event **atomically** in one transaction. Every rejected
transition attempt against an existing execution — a static-matrix violation
(before any DB update), an authorization failure, or a stale compare-and-swap —
appends an `execution_transition_rejected` event in a transaction **committed
before** the public exception is raised, so the rejection is never rolled back.
(A transition against a missing execution raises `execution_not_found` with no
audit — there is no execution to reference.)

Audit metadata carries `execution_id`, `previous_status`, `new_status`,
`request_id`, `attempt_number`, `actor`, and `reason_code`; the `action_id`,
`decision_id`, and `escalation_id` (= approval id) audit columns are populated
from the execution, linking to the Decision (which carries policy/engine
versions). No secrets or raw connector payloads are stored. Execution linkage
rides in `metadata_json` (already covered by the audit hash chain), so no new
hashed column is introduced and the hash protocol is unchanged.

## 14. API error codes

Each service error carries a stable `code`. The HTTP layer maps errors to these
codes **by exception type / `.code` only** — never by parsing the message text:

| Error | Code |
|---|---|
| `ExecutionTransitionError` | `invalid_execution_transition` |
| `ExecutionStaleStateError` | `stale_execution_state` |
| `ExecutionNotFoundError` | `execution_not_found` |
| `ExecutionNotAuthorizedError` | `execution_not_authorized` |
| `ApprovalRequiredError` | `approval_required` |
| `ApprovalExpiredError` | `approval_expired` |
| `ReauthorizationRequiredError` | `reauthorization_required` |
| `IdempotencyConflictError` | `idempotency_conflict` |
| `ExecutionLeaseBusyError` | `execution_lease_busy` |
| `ExecutionLeaseFencedError` | `execution_lease_fenced` |
| `ExecutionDeadlineExceededError` | `execution_deadline_exceeded` |
| `ExecutionOutcomeUnknownError` | `execution_outcome_unknown` |

`ExecutionStaleStateError` is a **subclass** of `ExecutionTransitionError` (so callers
catching the parent still catch it) carrying a distinct `code`. It is raised only when a
compare-and-swap loses against a still-present row (a concurrent change); a matrix-invalid
transition keeps raising the base `ExecutionTransitionError`. A vanished row raises
`ExecutionNotFoundError`.

### Live HTTP API mapping

The routes (`src/voscus/routes/executions.py`) are **live** and wrap this service —
they never reproduce the transition matrix. Full HTTP contract in `docs/api.md`.

- `POST /actions/{action_id}/executions` → `create_execution` (idempotency-keyed;
  201 new / 200 idempotent replay). The route selects new-vs-replay from the
  service-owned `ExecutionCreationResult.replayed` flag, never by inference.
- `POST /executions/{execution_id}/lease` claims authorized work for the owning
  agent and returns the owner/token plus server-owned expiry and deadline.
- `POST /executions/{execution_id}/lease/heartbeat` renews that fenced claim.
- `GET /executions/{execution_id}` → `get_execution`.
- `PATCH /executions/{execution_id}` → one agent transition, selected by the `transition`
  verb in the body (no client `expected_status`; compare-and-swap is server-owned):

  | `transition` | Service method |
  |---|---|
  | `authorize` | `authorize_execution` |
  | `start` | `start_execution` |
  | `complete` | `complete_execution` |
  | `fail` | `fail_execution` |
  | `cancel` | `cancel_execution` |
  | `confirm_cancelled` | `confirm_execution_cancelled` (`confirmed_by_executor=True`) |
  | `mark_timed_out` | `mark_execution_timed_out` |
  | `mark_unknown` | `mark_execution_unknown` |

Request IDs on these routes are **header-only** (`X-Request-ID`); a body `request_id`
is rejected. SDK `report_execution_started` composes create, authorize, claim,
and start, returning the lease on the Execution. `report_execution_result`
requires that lease and dispatches the terminal status to `complete`/`fail`/
`confirm_cancelled`/`mark_timed_out`/`mark_unknown`. Reconciliation is excluded
from this agent-authenticated route: uncertain outcomes are resolved only by
the dual-authenticated `/recovery/operations` surface. **`retry`
(`POST /executions/{id}/retry`) is live** and requires an idempotency key.

## 15. Request IDs

Every execution carries a `request_id` (traceability only, never an idempotency
key), validated by a shared, Flask-independent validator
(`voscus.domain_model.common.validate_request_id`: printable ASCII, ≤ 128 chars)
that the future HTTP layer reuses. It is included in every audit event.

## 16. Examples

```text
# ALLOW: automatic execution
create_execution(action, decision=ALLOW, idempotency_key="idem-allow-1") -> PENDING
authorize_execution()                            -> AUTHORIZED
start_execution()                                -> EXECUTING
complete_execution(result_summary="merged #42")  -> SUCCEEDED

# ESCALATE: needs an approved, unexpired Approval
create_execution(action, decision=ESCALATE, approval_id=A,
                 idempotency_key="idem-escalate-1") -> PENDING
authorize_execution()   # A is APPROVED + unexpired          -> AUTHORIZED
start_execution()                                            -> EXECUTING
mark_execution_timed_out()                                   -> TIMED_OUT
reconcile_execution(observed_outcome="succeeded")            -> SUCCEEDED

# ESCALATE where the Approval lapses before dispatch
authorize_execution()                        -> AUTHORIZED
# ... Approval expires ...
start_execution()                            -> CANCELLED (approval_expired_before_dispatch)

# BLOCK: never authorized
create_execution(action, decision=BLOCK, idempotency_key="idem-block-1") -> PENDING
authorize_execution()                        -> raises execution_not_authorized
                                                (execution_transition_rejected audited)

# Retry after a confirmed failure
fail_execution(failure_code="connector_5xx") -> FAILED
create_retry(request_id="...", idempotency_key="idem-retry-1")
    -> new PENDING (attempt_number=2)
```
