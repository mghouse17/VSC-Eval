# Approval Lifecycle API

The Approval Lifecycle API is the operator interface for reviewing high-risk agent
actions before they execute. It exposes the approval lifecycle Voscus already owns —
an ESCALATE decision persists an approval, a governed `AgentRuntime` blocks in
`ApprovalWaiter` until that approval resolves, and resolution goes through a
compare-and-swap on the append-only audit chain — over five HTTP endpoints.

The approval resource is **read-only governance state**. It never evaluates policy,
recomputes risk, or modifies actions. `GET` projects already-persisted governance
context deterministically; the resolve endpoints flip the persisted approval so the
existing execution lifecycle resumes (on approve) or never starts (on reject / cancel /
expire). There is no second approval system.

## Where approvals come from

Approvals **are** the `escalations` table: `approval_id` IS `escalation_id`. When the
decision engine returns ESCALATE, `persist_evaluation` writes the action, decision, and
a `pending` escalation atomically, and a governed run blocks:

```
Action → Normalize → Observe → Decision(ESCALATE) → persist_evaluation
      → escalations row (pending; expires_at stamped iff TTL configured)
      → AgentRuntime blocks in ApprovalWaiter.wait  (polls the row)

Operator:  GET /approvals            → sees the pending approval
           GET /approvals/{id}       → reviews the full governance detail
           POST .../approve|reject|cancel
                 → lazy-expire → resolve_escalation CAS (single winner) → audit event
      → ApprovalWaiter observes the new status → capability issued → ExecutionService
        create → authorize → start → terminal   (reject/cancel/expire → never starts)
```

The `voscus approvals` CLI is an HTTP client for this surface. It requires
`VOSCUS_API_URL` and a named operator credential in `VOSCUS_OPERATOR_KEY`; it
does not open the database and has no `--reviewed-by` escape hatch. Reviewer
identity always comes from API authentication.

## Approval state machine

`PENDING` is the only non-terminal status. All four resolutions are terminal and
mutually exclusive — the `WHERE status='pending'` compare-and-swap guarantees exactly
one is ever reached per approval.

```
                 ┌────────► APPROVED   (operator approved; execution resumes)
                 │
PENDING ─────────┼────────► REJECTED   (operator rejected; never executes)
   (start)       │
                 ├────────► CANCELLED  (operator cancelled the review; never executes)
                 │
                 └────────► EXPIRED    (TTL lapsed; lazy sweep; never executes)
```

Terminal set = `{APPROVED, REJECTED, CANCELLED, EXPIRED}`. There are no terminal →
terminal transitions; a repeat resolution is handled by the idempotency rules below.

## Endpoints

All endpoints require operator authentication via the `X-Voscus-Admin-Key` header and
carry a `request_id` (echoing `X-Request-ID` when supplied) — with one read-only
exception: an agent may read **its own** approval with `GET /approvals/{id}` (see
[Agent read access](#agent-read-access)).

| Method | Path | Purpose |
| ------ | ---- | ------- |
| `GET`  | `/approvals` | List approvals (filtered, newest-first, keyset-paginated) |
| `GET`  | `/approvals/{id}` | Full governance detail for one approval |
| `POST` | `/approvals/{id}/approve` | Approve → execution resumes |
| `POST` | `/approvals/{id}/reject` | Reject → execution never starts |
| `POST` | `/approvals/{id}/cancel` | Cancel the review → execution never starts |

### `GET /approvals`

Returns pending approvals by default, newest first. Optional query filters:
`status`, `agent` (alias `actor`), `action_type`, `decision`, `repository`,
`created_after`, `created_before`, `limit` (1–1000, default 50), and `cursor`.

Response: `{"approvals": [...], "next_cursor": <opaque|null>, "request_id": ...}`. Each
item carries the canonical approval envelope plus triage fields (`action_type`,
`decision`, `agent_id`, `target_system`, `target_resource`) and an `expiration` block.
Pass `next_cursor` back as `cursor` for the next page.

**Cursor format (changed).** Tokens are now `v1.<payload>.<signature>` — opaque,
versioned, size-capped, and HMAC-signed. A token is bound to the query kind, the
surface's scope, and a fingerprint of the *normalized* filters, so replaying one
against a different filter set is a deterministic `400 invalid_request` rather
than a page resumed at a position that means nothing in the new ordering. The
previous format — `base64("{created_at}|{escalation_id}")`, unversioned and
bound to nothing — is refused.

`limit` is deliberately **not** bound: page size changes how much of an ordered
sequence is returned, never which records are in it, so a client may change it
mid-traversal.

**`VOSCUS_CURSOR_SIGNING_KEY` is required.** This endpoint is cursor-only, so an
unset key makes it `503 cursor_signing_unavailable`. Serving page one with a null
`next_cursor` was the alternative and is worse — a client cannot distinguish that
from "no more results", so pagination would silently truncate. The key must be at
least 32 bytes and identical across every worker; rotating it invalidates
outstanding cursors (a deterministic `400`), which is the intended behaviour
since traversals are short-lived.

**Expiry is projected, not swept (changed).** Reading an approval no longer
*writes* to it. Previously both the list and detail paths ran a lazy sweep that
expired every due approval — a write transaction and an audit-chain append on
every `GET`, unbounded by `limit`. Because `created_at` is immutable, a row the
sweep moved into an `expired` result set landed at a position the cursor had
already passed and was never returned: the read caused its own omission.

`status` is now computed for display and filtering alike, so a due approval reads
as `expired` on both `GET /approvals` and `GET /approvals/{id}` even before any
writer records it. Materialization still happens, on the authorized mutation
paths — resolving a due approval expires it and emits exactly one
`approval_expired` event, as before.

**One instant per traversal.** The pending/expired boundary is pinned into the
first page's cursor and reused on every later page, so one scan sees one
boundary. Without it an approval crossing its deadline mid-scan could be skipped
by one page and repeated by the next.

### `GET /approvals/{id}`

Returns the full governance detail (see below) or `404 approval_not_found`. Carries
`approval_schema_version = 1` so future fields stay backwards-compatible.

#### Agent read access

So an agent can wait on the approval its `ESCALATE` created (`approval_id` in the
`POST /decisions` response), `GET /approvals/{id}` also accepts the **agent** key
(`Authorization: Bearer <key>` or `X-Voscus-API-Key`) when no `X-Voscus-Admin-Key` is
sent. It is deliberately narrow:

- **Own approvals only.** Ownership is the approval's Action's agent
  (`actions.agent_id`), the same link the executions routes use.
- **Non-disclosing.** Another agent's approval and an unknown id both return the
  identical `404 approval_not_found`, so an agent cannot probe for approvals.
- **Envelope, not the detail view.** The agent gets the canonical approval envelope
  (`approval_id`, `decision_id`, `action_id`, `status` — expiry-projected —
  `reviewer`, `review_outcome`, `reason`, `conditions`, timestamps, `metadata`) plus the
  `expiration` block. Never the operator detail: no `history`, `human_summary`,
  `technical_details`, `requesting_agent`, `decision_context` or `risk_dimensions`.
- **Read-only.** Listing, approving, rejecting and cancelling stay operator-only; an
  agent key there gets `401 missing_admin_key`. An agent can never resolve its own
  approval.
- If `X-Voscus-Admin-Key` is present the operator path is used, unchanged, whatever
  else is sent. A wrong agent key is `403 invalid_api_key`.

Enforced by `tests/test_decisions_approval_id.py`.

### `POST /approvals/{id}/approve|reject|cancel`

Body: `{"reason": "<text>"}` — optional (`reason` defaults to a per-verb label).
Any other field is `400 invalid_request`. On success returns the canonical approval
record (`200`).

**`reviewer` is not a body field** (audit Gate 1 item 2). The reviewer is the
authenticated admin principal, recorded unconditionally together with
`identity_source = "api_authenticated"`. It used to be a caller-supplied label the
server fell back on, which meant reviewer provenance could not be verified at
authorization time — and only `api_authenticated` may later authorize an execution,
so a self-asserted name would have produced an approval nothing could spend.

`conditions` is **rejected**, not accepted-and-ignored: Voscus has no condition
evaluator, and an approval condition that is silently dropped is a security
downgrade — the operator believes they constrained the approval when they did not.
Consumption independently refuses any approval carrying conditions, so the
guarantee survives the route ever being loosened.

## Approval detail

Every detail response has two halves — a deterministic human summary and exact
technical fields — plus governance context. The summary is **constructed
deterministically** (never generated by an LLM) by `ApprovalSummaryFormatter`, which is
shared by all operator surfaces:

```
Data mutate

Requested by acme-agent

Repository:
acme/backend

Risk:
High

Reason:
Protected branch deletion requires approval.

Decision:
ESCALATE
```

Sections:

- **`human_summary`** — the block above.
- **`technical_details`** — `request_id`, `action_id`, `decision_id`, `approval_id`,
  `execution_id`, `policy_version`, `facts_source`, `connector`, `action_type`,
  `target`, `created_at`, `expires_at`.
- **`requesting_agent`** — `agent_name`, `agent_type`, `session_id`, `run_id`, `roles`.
- **`session_objective`** — the original high-level objective (`context.goal`), bounded.
- **`decision_context`** — `outcome`, `matched_rules` (triggered policy rules),
  `warnings`, `rationale`, `facts_source`, `policy_version`, and safe
  `observed` connector facts.
- **`risk_dimensions`** — `risk_level`, `overall_risk`, per-dimension `scores`
  (security/operational/compliance/financial), `environment`, and observed booleans.
- **`blast_radius`** — the persisted blast-radius projection (scope, affected systems,
  affected users, recovery difficulty, human summary).
- **`reversibility`** — `reversible`, `difficulty`, `time_estimate`.
- **`repository_context`** — `system`, `resource`, and allowlisted repo identifiers.
- **`expiration`** — `created_at`, `expires_at`, `remaining_seconds` (floored at 0),
  `expired`, all computed server-side.
- **`history`** — the immutable audit history, **oldest → newest**, each entry
  `{event, actor, actor_type, timestamp, note}` (from `escalation_created`,
  `escalation_resolved`, `approval_expired`).

## Idempotency & conflicts

Resolution is a single-winner compare-and-swap:

- **Unknown id** → `404 approval_not_found`.
- **Already resolved with the same outcome** → `200`, replays the record (idempotent).
- **Already resolved with a different outcome** → `409 approval_already_resolved`
  (the message names the current terminal status).
- **Expired** → `409 approval_expired`.

Concurrent approve / reject / cancel requests can never produce conflicting states —
exactly one wins the CAS; the losers receive the terminal-state responses above.

## Expiration

Expiration is **opt-in and off by default**. When `VOSCUS_APPROVAL_TTL_SECONDS` is
unset, `expires_at` stays `NULL`, approvals never expire, and the API reports
`expires_at: null`, `remaining_seconds: null`, `expired: false` — today's behavior
exactly.

When `VOSCUS_APPROVAL_TTL_SECONDS` is a positive integer, escalation creation
atomically stamps `expires_at = created_at + TTL`. Enforcement is **lazy** (no
background worker): on GET, list, resolve, and waiter polling, a due `pending` approval
is atomically transitioned to `expired` (compare-and-swap; only one caller records it)
and an `approval_expired` audit event is appended. A resolve against an expired
approval returns `409 approval_expired`; the waiter observes `EXPIRED` and the execution
never starts. `remaining_seconds` floors at 0. All timing uses the server clock — never
a client clock.

## An approval is a single-use execution authorization

Approving is not granting a standing permit. An APPROVED approval authorizes
**at most one** Execution, across every path — the Execution HTTP API, the
shipped SDK, `AgentRuntime`, the GitHub gateway, and the guarded executors.
Authorizing an Execution spends the approval in the same transaction that moves
it `PENDING -> AUTHORIZED`; a second Execution presenting the same approval is
refused with `409 approval_already_consumed` and stays `PENDING`.

Two consequences operators notice in practice:

- **Retrying a failed ESCALATE execution needs a fresh approval.** The failed
  attempt already spent the original, so `POST /executions/{id}/retry` returns
  `409 reauthorization_required`. Re-evaluate the action to obtain a new
  decision and approval. A pre-authorization cancellation is the exception: it
  never spent the approval, so that approval remains usable once.
- **Reloading policy invalidates outstanding approvals.** An approval is bound
  to the policy version its decision was evaluated under, so after
  `POST /admin/reload-policy` an unspent approval granted under the previous
  version fails closed with `409 approval_stale_policy`. Resolve outstanding
  approvals before reloading, or expect the affected agents to re-request.

Authorization additionally requires authenticated reviewer provenance: only an
approval resolved through this operator-authenticated API
(`identity_source = api_authenticated`) may authorize an execution. A CLI or
self-asserted reviewer string is recorded for audit and refused at authorization
with `403 approval_provenance_unverified`.

## Security model

The API surfaces only booleans, enums, counts, digests, identifiers, timestamps, and
safe target identifiers. It **never** returns tokens, API keys, `Authorization`
headers, secret values, credential matches, raw file bytes, raw diffs, environment-
variable values, `payload.requested` content, or stack traces. Connector-observed facts
are drawn from an explicit allowlist (the observer layer already guarantees they carry
no secret material); repository identifiers are drawn from a conservative key allowlist;
the agent-controlled `session_objective` is bounded and treated as untrusted display
text. Operator authentication is required for every endpoint, except the agent's
read-only, own-approval envelope described in [Agent read access](#agent-read-access).

## SDK

`voscus_sdk.resources.approvals.Approvals` covers the surface:
`list(...)` (with the filters above), `get(id)`, `wait(id, ...)` (bounded Option-B
polling that returns on APPROVED and raises typed errors on REJECTED / EXPIRED /
CANCELLED), and `approve(...)` / `reject(...)` / `cancel(...)`. The parsed `Approval`
model exposes `remaining_seconds` and `expired` alongside the canonical envelope.

## Audit

Every state change is an audit event on the shared hash chain, linked by
`action_id` / `decision_id` / `escalation_id`: `escalation_created` (creation),
`escalation_resolved` (approve / reject / cancel, with the outcome in `human_review`),
and `approval_expired` (lazy expiry). No approval audit logic is duplicated — the API
reuses the existing append-only writers, and `GET` performs no audit write of its own
except the lazy-expiry transition when a row is actually due.
