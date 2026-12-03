# voscus_sdk

The typed, synchronous Python client for the Voscus HTTP API. It keeps **all
business logic server-side** — the SDK never evaluates policy, computes risk, or
decides execution state locally. It only builds authenticated requests, parses
typed responses, and maps errors to a typed exception hierarchy.

```python
from voscus_sdk import VoscusClient, generate_idempotency_key

with VoscusClient(api_key="vsk_live_…", base_url="https://voscus.example") as client:
    result = client.decisions.evaluate({"action": {...}})   # preview, no persistence
    print(result.decision)                                  # DecisionOutcome.ALLOW

    decision_key = generate_idempotency_key()  # retain until response is observed
    audited = client.decisions.create(
        {"action": {...}}, idempotency_key=decision_key
    )                                                       # persists an audited record
    print(audited.request_id)
```

- **Transport:** one pooled `httpx.Client` (synchronous).
- **Auth:** canonical `Authorization: Bearer <api-key>` (the server also still
  accepts the legacy `X-Voscus-API-Key`). Any non-empty key string is accepted in
  v0.1. **The key never appears in `repr`, logs, exceptions, or serialized config.**
- **Reliability:** per-attempt `X-Request-ID` (`req_<uuidv7>`); the caller creates
  and retains one `Idempotency-Key` (`idem_<uuidv7>`) for each persisted Decision
  or Execution attempt, and the transport reuses it across HTTP retries;
  exponential backoff with jitter honors `Retry-After`.
- **Import boundary:** the SDK imports only the standard library and `httpx` —
  never any private `voscus.*` server module — so it can later be extracted to a
  standalone `voscus-sdk` distribution.

## Support matrix

`decisions`, `executions`, typed GitHub operations, and guarded filesystem,
shell, and Git operations are end-to-end functional
against today's server. Approval reads and resolution routes are live and require a
named operator credential; a shared legacy operator credential may inspect but
cannot authorize execution. Sessions and runs are authenticated, server-persisted
resources with project ownership and outer idempotency.

Operator authority is deliberately separate. Use `VoscusOperatorClient` for
approvals; add `agent_api_key=` only for the dual-authenticated recovery resource.
The agent-facing `VoscusClient` must never be initialized with an operator key.

There is also a **high-level workflow surface**: live `sessions`/`runs`, a live
linked `decisions.request`, live
`executions.report_started` / `executions.report_result`, and live
`approvals.wait`. Each top-level `client.<verb>` method is a thin wrapper that
delegates to the canonical resource method below.

| Resource | Method | Intended endpoint | Status |
|---|---|---|---|
| `sessions` | `start / get / complete(…)` — also `client.start_session/complete_session` | `POST/GET/PATCH /sessions[...]` | **Live** — authenticated, project-scoped, persisted, idempotent mutations |
| `sessions` | `cancel(session, *, summary)` — also `client.cancel_session` | `POST /sessions/{id}/cancel` | **Live** — `summary` required. Needs a server serving this route; `complete()` still uses `PATCH` for every status, including `cancelled`, and works against older servers |
| `sessions` | `list(*, status, started_from/to, ended_from/to, limit, cursor)` | `GET /sessions` | **Live** — a `Page` of `SessionListItem`, each with the caller-scoped child counts and the newest open Run |
| `runs` | `start / get / complete(…)` — also `client.start_run/complete_run` | `POST /sessions/{id}/runs`, `GET/PATCH /runs/{id}` | **Live** — authenticated child ownership and immutable terminal state |
| `decisions` | `create(action, *, idempotency_key)` | `POST /decisions` | **Live** — evaluates + persists; caller-owned key required |
| `decisions` | `evaluate(action)` | `POST /evaluate` | **Live** — preview, no persistence |
| `decisions` | `request(action, *, idempotency_key, session_id=None, run_id=None, …)` — also `client.request_decision` | `POST /decisions` | **Live** — composes `create`; exposes derived `requires_approval` and, on ESCALATE, `approval_id` |
| `approvals` | `get(approval_id)` / `wait(approval_id, *, timeout=300.0, poll_interval=2.0)` — also `client.wait_for_approval` | `GET /approvals/{id}` (bounded poll) | **Live** — the agent key reads the agent's **own** approvals (envelope only); an operator key reads any |
| `approvals` | `list / approve / reject / cancel(…)` | `GET`/`POST /approvals[...]` | **Live** — named operator credential required (`VoscusOperatorClient`) |
| `executions` | `report_started(*, action_id, decision_id, executor_type, executor_id, idempotency_key, …)` — also `client.report_execution_started` | create → authorize → claim → start | **Live** — caller-owned key required; returns an EXECUTING record carrying its lease |
| `executions` | `report_result(execution_id, *, lease, status, …)` — also `client.report_execution_result` | `PATCH /executions/{id}` | **Live** — fenced terminal reporting |
| `executions` | `claim(execution_id, lease_owner=…) / heartbeat(lease)` | `POST /executions/{id}/lease[...]` | **Live** — authenticated remote-worker ownership |
| `executions` | `create(…, idempotency_key=…) / get / authorize / start / complete / fail / cancel / confirm_cancelled / mark_timed_out / mark_unknown` | `POST /actions/{id}/executions`, `GET`/`PATCH /executions/{id}` | **Live** — create key required |
| `executions` | `retry(execution_id, …)` | `POST /executions/{id}/retry` | **Live**; requires an idempotency key |
| `github` | `execute(typed_operation, idempotency_key=…, project_key=…)` | `POST /github/operations` | **Live** — all seven governed operations; server-owned credential and allowlist |
| `filesystem` | `execute(FilesystemRead/Write/Delete/Mkdir/Rename/Move, …)` | `POST /filesystem/operations` | **Live** — server-owned workspace and policy; bytes use base64 |
| `shell` | `execute(ShellRun, …)` | `POST /shell/operations` | **Live** — argv-only; server-owned executable policy and process controls |
| `git` | `execute(GitCommit/GitPush, …)` | `POST /git/operations` | **Live** — structured operations; server-owned repository, binary, and remotes |

Guarded Git accepts `GitStage`, `GitCommit`, and `GitPush`; staging always
requires named-operator approval and selects explicit paths only. The operator
client also exposes typed recovery `list`, `get`, `reconcile`, and `resolve`
methods when constructed with both operator and owning-agent credentials.

GitHub mutations use immutable SDK request models such as `CreatePullRequest`,
`DeleteBranch`, and `UpdateRepositoryContent`. The models serialize only typed
operation fields; they expose no token, arbitrary URL, method, or header controls.
An escalation raises `VoscusApprovalPendingError`, carrying `approval_id`,
`action_id`, and `decision_id`. Resolve that approval through the authenticated
operator API, then invoke the same request with the same idempotency key to resume
safely.

```python
from voscus_sdk import DeleteBranch, VoscusClient, VoscusApprovalPendingError

operation = DeleteBranch(
    owner="octocat", repository="hello-world", branch="feature",
    expected_sha="0123456789abcdef0123456789abcdef01234567",
)
with VoscusClient(api_key="vsk_live_...", base_url="https://voscus.example") as client:
    try:
        result = client.github.execute(operation, idempotency_key="delete-feature-42")
    except VoscusApprovalPendingError as exc:
        # Resolve through the named-operator API, then retry this exact call/key.
```

**Execution route limitations (server v0.1).** Transition `PATCH`es are
CAS-protected but **not** deduplicated by `Idempotency-Key`: a repeated request
after a successful but unobserved response may return a transition conflict rather
than replaying the original response. Transition-time `metadata` is not stored
(execution metadata is create-only), and `mark_timed_out` / `mark_unknown` accept
no result/evidence fields — so `report_result(…, result_metadata=…)` and evidence
on the timed-out/unknown transitions are not yet server-supported. Request IDs on
these routes are header-only (`X-Request-ID`); a body `request_id` is rejected.

Dispatch-capable transitions require the `ExecutionLease` returned by `claim`.
`report_started` claims automatically and exposes that lease as
`execution.lease`; callers performing long external work should call
`client.executions.heartbeat(execution.lease)` before its expiry. Automatic
background heartbeat scheduling is not yet provided.

**Lifecycle semantics.** Session/Run ids and timestamps are server-issued and
authoritative. Every mutation carries an outer idempotency key; agent and project
ownership are checked without disclosing cross-tenant existence. A run belongs to
one active session, terminal records are immutable, and decision requests may carry
`session_id`/`run_id`; the server verifies that linkage and updates the action and
decision hierarchy in the same transaction as decision persistence.

## End-to-end workflow

The high-level methods compose the lower-level resources. `request_decision` and
execution reporting (`report_execution_started` / `report_execution_result`) are
live, including authenticated approval reads and persistent session/run linkage.

```python
from voscus_sdk import (
    VoscusClient, DecisionOutcome, ExecutionStatus, RunStatus, SessionStatus,
    VoscusApprovalRejectedError, VoscusApprovalExpiredError,
    VoscusApprovalCancelledError, VoscusApprovalWaitTimeoutError,
)

with VoscusClient(api_key="vsk_live_…", base_url="https://voscus.example") as client:
    # Live, authenticated and persisted:
    session = client.start_session(agent_name="claude-code", metadata={"repo": "org/x"})
    run = client.start_run(session=session, objective="Update repository configuration")

    # Live decision with server-verified session/run linkage:
    decision = client.request_decision(action, session_id=session.session_id,
                                       run_id=run.run_id)

    if decision.decision is DecisionOutcome.BLOCK:
        client.complete_run(run, status=RunStatus.CANCELLED, summary="blocked by policy")
        client.complete_session(session, status=SessionStatus.COMPLETED)
        return

    if decision.requires_approval:  # derived: decision is ESCALATE
        try:
            # /decisions returns the approval it created as decision.approval_id.
            # Client timeout (below) is distinct from server EXPIRED.
            client.wait_for_approval(decision.approval_id, timeout=300.0, poll_interval=2.0)
        except (VoscusApprovalRejectedError, VoscusApprovalExpiredError,
                VoscusApprovalCancelledError, VoscusApprovalWaitTimeoutError) as exc:
            client.complete_run(run, status=RunStatus.CANCELLED, summary=str(exc))
            client.complete_session(session, status=SessionStatus.COMPLETED)
            return

    # Report execution start (live) — server-confirmed EXECUTING:
    execution = client.report_execution_started(
        action_id=decision.action_id, decision_id=decision.decision_id,
        approval_id=decision.approval_id,  # None unless the decision escalated
        executor_type="connector", executor_id="gh1",
        external_execution_id="tool-call-123",
        idempotency_key="exec-tool-call-123",  # reuse it if you retry this call
    )

    # Report the terminal result (live) — status must be terminal:
    client.report_execution_result(
        execution.execution_id, lease=execution.lease,
        status=ExecutionStatus.SUCCEEDED,
        result_summary="Configuration updated", result_metadata={"commit": "abc123"},
    )

    client.complete_run(run, status=RunStatus.SUCCEEDED, summary="done")
    client.complete_session(session, status=SessionStatus.COMPLETED)
```

Listing Sessions, and abandoning one:

```python
page = client.sessions.list(status="active", limit=25)
for item in page:                      # SessionListItem
    print(item.session_id, item.run_count, item.active_run_count)
    if item.active_run is not None:
        print("  newest open run:", item.active_run.run_id)

while page.has_more:                   # keep the filters identical across pages
    page = client.sessions.list(status="active", limit=25, cursor=page.next_cursor)

# A cancellation states its reason; the server requires one.
client.cancel_session(session, summary="superseded by a newer plan")
```

The counts are **this caller's view** — another agent's Runs under a shared
Session are not included — while `last_activity_at` covers all trusted work on
the Session. Each count is `None` rather than `0` when the server does not
report it, so an older deployment is distinguishable from an empty Session.
Completing a Session fails with `409 session_has_open_executions` while any
Execution in it is still unresolved; cancelling does not.

`wait_for_approval` returns the `Approval` **only** when APPROVED; every other
terminal state raises a typed exception (`…Rejected/…Expired/…Cancelled`), and the
client-side deadline raises `VoscusApprovalWaitTimeoutError` — **distinct** from the
server-side `EXPIRED` status. Polling is bounded (positive, finite `timeout`; no
"wait forever") and uses a monotonic clock.

## Exceptions

All errors subclass `VoscusError`. Transport failures raise
`VoscusConnectionError` / `VoscusTimeoutError`; API error envelopes map by
`(status, code)` to `VoscusAuthenticationError`, `VoscusValidationError`,
`VoscusPolicyNotLoadedError`, `VoscusRateLimitError`, `VoscusNotFoundError`,
`VoscusConflictError` (and `VoscusIdempotencyConflictError`),
`VoscusExecutionTransitionError`, `VoscusServerError`, and
`VoscusServiceUnavailableError`. Each API error carries `status_code`, `code`,
and `request_id`.

The approval-wait contract adds a client-side family under
`VoscusApprovalError(VoscusError)`: `VoscusApprovalRejectedError`,
`VoscusApprovalExpiredError`, `VoscusApprovalCancelledError` (the terminal
non-approved statuses, each carrying the `Approval`), and
`VoscusApprovalWaitTimeoutError` (the client polling deadline — **not** a server
expiry). Local session/run validation raises `VoscusValidationError`.

### When Voscus cannot answer at all

`VoscusInvalidResponseError` is raised when the server answers but the answer
cannot be believed — a success status whose body is undecodable, or whose shape
does not satisfy the model it claims to be, **including a list envelope that is
absent or not a list**. A malformed collection therefore raises rather than
returning `[]`: an empty list is indistinguishable from "nothing pending", and
inferring it from an unparseable response is precisely the silent inference the
outage contract forbids.

It is deliberately **not** a `VoscusValidationError`. That class means *you* sent
something invalid, and is what an authoritative `400` produces; this one means
the server is broken. Treat it as an outage — the same way you treat
`VoscusConnectionError`, `VoscusTimeoutError`, and `VoscusServiceUnavailableError`.

Full rules — the complete fail-closed condition list, the bounded same-key retry
contract, the difference between a provably-zero-effect pre-dispatch outage and
an ambiguous post-dispatch one, and why `/router-health` is not readiness — are
normative in [`docs/outage-behavior.md`](../../docs/outage-behavior.md).

### An approval is a single-use execution authorization

An approval is **not a reusable permit**: it authorizes at most one Execution.
Two server codes surface that, mapped by `code` rather than status:

| Code | Exception | Meaning |
|---|---|---|
| `approval_already_consumed` | `VoscusApprovalAlreadyConsumedError` | the approval already authorized another Execution |
| `approval_superseded`, `approval_stale_policy`, `approval_conditions_unsupported`, `approval_provenance_unverified`, `approval_binding_mismatch`, `approval_capability_unrecoverable`, `approval_rejected`, `approval_cancelled`, `approval_not_approved`, `approval_not_authorizable` | `VoscusApprovalNotAuthorizableError` | the approval cannot authorize, for some other reason |

Both subclass `VoscusConflictError` and are never retried — retrying can only
produce the same answer. `approval_provenance_unverified` arrives with HTTP 403
but is deliberately **not** `VoscusAuthenticationError`: the API key was
accepted, and it is the approval that cannot authorize, so re-authenticating is
not the fix.

**Effect on `report_started`.** Once an approval has authorized an Execution it
cannot authorize another, so a genuinely new Execution needs a new decision and
approval. Note which error you actually get:

- calling `report_started` again with a **different** idempotency key is stopped
  earlier, by attempt linearity — `execution_attempt_conflict`, before approval
  consumption is ever reached;
- calling it again with the **same** key returns the same Execution (no second
  row is created), but the authorize step then reports
  `invalid_execution_transition` if that Execution has already started. That is
  not a clean replay of the whole workflow — inspect the Execution with
  `executions.get(...)` rather than assuming it re-ran;
- `approval_already_consumed` is what a *different* Execution gets when it tries
  to authorize against an already-spent approval.

## Retry semantics

Retryable: connection errors, timeouts, and HTTP `408/429/502/503/504`. Never
retried: validation, authentication, idempotency-conflict, approval-authorization,
and execution-transition failures. Mutating requests (`POST`/`PATCH`) are retried
**only** when an idempotency key is present, so a retry can never duplicate a
side effect; `GET` is always eligible.

For `decisions.create/request` and `executions.create/report_started/retry`, the
SDK intentionally does not generate the logical-operation key inside the call.
Generate it before the first call and persist it across process restarts until an
authoritative response is observed. Supplying a new key after a lost response is
not a retry; for an Execution it is rejected as `execution_attempt_conflict` when
the Decision or retry parent already owns its attempt.

## Request safety

Every identifier the SDK places in a URL path (`approval_id`, `execution_id`,
`session_id`, `run_id`, `project_id`, `operation_ref`, `action_id`) goes through
`voscus_sdk.identifiers.path_segment`:

- values that can never be an id — non-strings, empty or whitespace-only, `.`,
  `..`, or containing non-printable characters — raise `VoscusValidationError`
  **before any network I/O**;
- everything else is percent-encoded as exactly one path segment, so `/`, `?`,
  `#` and `..` inside an id cannot change which endpoint an authenticated request
  reaches (`"../admin/reload-policy"` is sent as `..%2Fadmin%2Freload-policy`).

Ids stay opaque — no format is assumed — and ordinary ids (UUIDs, `sess_…`,
`gh_…`) are sent unchanged. This matters most when an agent passes along an id it
read from untrusted text. The client never follows redirects (httpx's default),
so credentials are not re-sent to a redirect target.

## Runtime dependency & packaging

The SDK ships inside the **`voscus-cli`** distribution (`pip install voscus-cli`),
together with the `voscus` server package and CLI. `httpx` is a declared runtime
dependency of that package (`httpx>=0.28.1,<0.29`) and the `py.typed` marker is
shipped in the wheel, so installed-package type checking works.

The SDK's import boundary is unchanged: it imports only the standard library and
`httpx`, never `voscus.*`. In a repository checkout, both `requirements.txt` (the
pinned server set the Docker image installs — the server's outbound transport
also uses `httpx`) and `requirements-dev.txt` provide it.

## Notes

- On an ESCALATE decision, `decisions.create` also returns
  `EvaluationResponse.approval_id`, the pending approval it created; pass it to
  `approvals.wait`. It is `None` for every other outcome and on `decisions.evaluate`.
- `decisions.create` (`POST /decisions`) returns the server-assigned
  `EvaluationResponse.action_id` and `EvaluationResponse.decision_id`, so the
  decision → execution handoff needs no out-of-band lookup: pass them straight to
  `executions.create(action_id, ExecutionCreateRequest(decision_id=…, …))`. They are
  `None` on `decisions.evaluate` (`POST /evaluate` is preview — nothing is persisted).
- One Decision owns at most one root Execution, and each Execution owns at most
  one direct retry child. Create a new Decision for a genuinely new root attempt;
  do not rotate idempotency keys to retry an existing one.
- `default_project_key` is the client-wide project LOOKUP KEY, sent as the
  `X-Voscus-Project-Key` header. `default_project_id` remains accepted as a
  deprecated alias; setting both to different values raises. It is applied to
  neither the `executions` request body (that field is a durable `project_id`
  the server validates against the action's Project) nor the `approvals` query
  string (that route takes no project filter). It is intentionally **not**
  attached to
  `/decisions` or `/evaluate` payloads:
  the Phase-0 engine `Action` schema has no `project_id` field and rejects unknown
  fields, so injecting it would produce `invalid_action`.
- This is v0.1: synchronous only. An async client is out of scope.


## Pagination

`approvals.list_page(...)` returns a `Page` — `items`, `next_cursor`, `has_more`
— and is the form that can actually traverse. `approvals.list(...)` keeps its
original bare-list signature and therefore stops at page one; it is retained
unchanged for existing callers.

```python
cursor = None
while True:
    page = client.approvals.list_page(status="pending", limit=50, cursor=cursor)
    for approval in page:
        ...
    cursor = page.next_cursor
    if cursor is None:
        break
```

The cursor is an **opaque server token**. Pass it back verbatim; do not parse,
construct, or reuse one against a different query — the server binds each token
to its query kind, scope and normalized filters and refuses a mismatch with
`400 invalid_cursor`. Changing `limit` mid-traversal *is* allowed: page size is
not part of the binding.
