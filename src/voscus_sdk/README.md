# voscus_sdk

The typed, synchronous Python client for the Voscus HTTP API. It keeps **all
business logic server-side** — the SDK never evaluates policy, computes risk, or
decides execution state locally. It only builds authenticated requests, parses
typed responses, and maps errors to a typed exception hierarchy.

```python
from voscus_sdk import VoscusClient

with VoscusClient(api_key="vsk_live_…", base_url="https://voscus.example") as client:
    result = client.decisions.evaluate({"action": {...}})   # preview, no persistence
    print(result.decision)                                  # DecisionOutcome.ALLOW

    audited = client.decisions.create({"action": {...}})    # persists an audited record
    print(audited.request_id)
```

- **Transport:** one pooled `httpx.Client` (synchronous).
- **Auth:** canonical `Authorization: Bearer <api-key>` (the server also still
  accepts the legacy `X-Voscus-API-Key`). Any non-empty key string is accepted in
  v0.1. **The key never appears in `repr`, logs, exceptions, or serialized config.**
- **Reliability:** per-attempt `X-Request-ID` (`req_<uuidv7>`); one reused
  `Idempotency-Key` (`idem_<uuidv7>`) across a mutation's retries; exponential
  backoff with jitter honoring `Retry-After`.
- **Import boundary:** the SDK imports only the standard library and `httpx` —
  never any private `voscus.*` server module — so it can later be extracted to a
  standalone `voscus-sdk` distribution.

## Support matrix

`decisions` and `executions` are end-to-end functional against today's server —
the one exception is `executions.retry` (`POST /executions/{id}/retry`), whose
server route is not implemented yet. The `approvals` resource is **client contract
complete** — request building and response parsing are implemented and unit-tested
against mocked responses — but its **server routes do not exist yet**. Calling a
pending route against a live server returns `404`, which the SDK raises as
`VoscusNotFoundError`.

There is also a **high-level workflow surface**: local-only `sessions`/`runs`
correlation helpers (no HTTP, no persistence), a live `decisions.request`, live
`executions.report_started` / `executions.report_result`, and pending-route
`approvals.wait`. Each top-level `client.<verb>` method is a thin wrapper that
delegates to the canonical resource method below.

| Resource | Method | Intended endpoint | Status |
|---|---|---|---|
| `sessions` | `start / complete(…)` — also `client.start_session/complete_session` | *(none — local)* | **Local-only, non-persisted** correlation object |
| `runs` | `start / complete(…)` — also `client.start_run/complete_run` | *(none — local)* | **Local-only, non-persisted** correlation object |
| `decisions` | `create(action, *, idempotency_key=None)` | `POST /decisions` | **Live** — evaluates + persists |
| `decisions` | `evaluate(action)` | `POST /evaluate` | **Live** — preview, no persistence |
| `decisions` | `request(action, *, session_id=None, run_id=None, …)` — also `client.request_decision` | `POST /decisions` | **Live** — composes `create`; exposes derived `requires_approval` |
| `approvals` | `wait(approval_id, *, timeout=300.0, poll_interval=2.0)` — also `client.wait_for_approval` | `GET /approvals/{id}` (bounded poll) | Requires a future server route |
| `approvals` | `list / get / approve / reject(…)` | `GET`/`POST /approvals[...]` | Requires a future server route |
| `executions` | `report_started(*, action_id, decision_id, executor_type, executor_id, …)` — also `client.report_execution_started` | `POST /actions/{id}/executions` → `PATCH /executions/{id}` ×2 | **Live** — composes create→authorize→start |
| `executions` | `report_result(execution_id, *, status, …)` — also `client.report_execution_result` | `PATCH /executions/{id}` | **Live** — dispatches the terminal transition |
| `executions` | `create / get / authorize / start / complete / fail / cancel / confirm_cancelled / mark_timed_out / mark_unknown / reconcile(…)` | `POST /actions/{id}/executions`, `GET`/`PATCH /executions/{id}` | **Live** |
| `executions` | `retry(execution_id, …)` | `POST /executions/{id}/retry` | Requires a future server route |

**Execution route limitations (server v0.1).** Transition `PATCH`es are
CAS-protected but **not** deduplicated by `Idempotency-Key`: a repeated request
after a successful but unobserved response may return a transition conflict rather
than replaying the original response. Transition-time `metadata` is not stored
(execution metadata is create-only), and `mark_timed_out` / `mark_unknown` accept
no result/evidence fields — so `report_result(…, result_metadata=…)` and evidence
on the timed-out/unknown transitions are not yet server-supported. Request IDs on
these routes are header-only (`X-Request-ID`); a body `request_id` is rejected.

**Local-only semantics.** `Session`/`Run` ids are client-generated (`sess_…`/`run_…`)
and never sent to the server; their timestamps are SDK-local convenience metadata,
**not** authoritative server timestamps, and must not be compared with server
lifecycle timestamps. `session_id`/`run_id` passed to `request_decision` are
**correlation-only** — logged, never transmitted (the server accepts no such field).

## End-to-end workflow

The high-level methods compose the lower-level resources. `request_decision` and
execution reporting (`report_execution_started` / `report_execution_result`) are
live; approval waiting still targets a **pending server route** (it raises
`VoscusNotFoundError` against the current server), and sessions/runs are
**local-only** correlation helpers.

```python
from voscus_sdk import (
    VoscusClient, DecisionOutcome, ExecutionStatus, RunStatus, SessionStatus,
    VoscusApprovalRejectedError, VoscusApprovalExpiredError,
    VoscusApprovalCancelledError, VoscusApprovalWaitTimeoutError,
)

with VoscusClient(api_key="vsk_live_…", base_url="https://voscus.example") as client:
    # Local-only correlation (no HTTP; ids are client-side only):
    session = client.start_session(agent_name="claude-code", metadata={"repo": "org/x"})
    run = client.start_run(session=session, objective="Update repository configuration")

    # Live decision (POST /decisions). session_id/run_id are logged, never sent:
    decision = client.request_decision(action, session_id=session.session_id,
                                       run_id=run.run_id)

    if decision.decision is DecisionOutcome.BLOCK:
        client.complete_run(run, status=RunStatus.CANCELLED, summary="blocked by policy")
        client.complete_session(session, status=SessionStatus.ENDED)
        return

    if decision.requires_approval:  # derived: decision is ESCALATE
        try:
            # The /decisions response carries no approval_id today — supply it
            # out-of-band. Client timeout (below) is distinct from server EXPIRED.
            client.wait_for_approval(approval_id, timeout=300.0, poll_interval=2.0)
        except (VoscusApprovalRejectedError, VoscusApprovalExpiredError,
                VoscusApprovalCancelledError, VoscusApprovalWaitTimeoutError) as exc:
            client.complete_run(run, status=RunStatus.CANCELLED, summary=str(exc))
            client.complete_session(session, status=SessionStatus.ENDED)
            return

    # Report execution start (live) — server-confirmed EXECUTING:
    execution = client.report_execution_started(
        action_id=action_id, decision_id=decision.request_id,
        executor_type="connector", executor_id="gh1",
        external_execution_id="tool-call-123",
    )

    # Report the terminal result (live) — status must be terminal:
    client.report_execution_result(
        execution.execution_id, status=ExecutionStatus.SUCCEEDED,
        result_summary="Configuration updated", result_metadata={"commit": "abc123"},
    )

    client.complete_run(run, status=RunStatus.SUCCEEDED, summary="done")
    client.complete_session(session, status=SessionStatus.ENDED)
```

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

## Retry semantics

Retryable: connection errors, timeouts, and HTTP `408/429/502/503/504`. Never
retried: validation, authentication, idempotency-conflict, and
execution-transition failures. Mutating requests (`POST`/`PATCH`) are retried
**only** when an idempotency key is present, so a retry can never duplicate a
side effect; `GET` is always eligible.

## Runtime dependency & packaging

**Importing or using `voscus_sdk` requires the SDK dependency set, which currently
includes `httpx`.** `httpx` is a *runtime* dependency of the SDK — it is needed to
use the client at all, not just to develop it. The Voscus **server** runtime, by
contrast, remains httpx-free. "Server requirements stay httpx-free" is therefore
**not** the same statement as "the SDK has no runtime dependency."

In this monorepo the SDK dependency set is provided through
[`requirements-dev.txt`](../../requirements-dev.txt) (which pins `httpx==0.28.1`).
**Installing only `requirements.txt` (the server dependencies) does not install the
SDK's dependencies** — anyone importing `voscus_sdk` must install the SDK/dev set
as well.

**Future packaging note.** When the SDK is packaged for distribution, `httpx` should
be declared as a real runtime dependency and the `py.typed` marker shipped inside
the built package (so *installed-package* type checking, not only source-tree
checking, sees it). The concrete mechanism is deliberately **left open** here — an
optional SDK extra inside a combined package vs. a standalone `voscus-sdk`
distribution. Any snippet below is **illustrative only**; this project has **not**
chosen between these structures:

```toml
# Illustrative — NOT a selected packaging model.
# Combined package with an optional SDK extra:
[project.optional-dependencies]
sdk = ["httpx==0.28.1"]

# …or a standalone voscus-sdk distribution:
# [project]
# dependencies = ["httpx>=0.28,<0.29"]

# Either way, ship the type marker in the built package:
[tool.setuptools.package-data]
voscus_sdk = ["py.typed"]
```

## Notes

- `decisions.create` (`POST /decisions`) returns the server-assigned
  `EvaluationResponse.action_id` and `EvaluationResponse.decision_id`, so the
  decision → execution handoff needs no out-of-band lookup: pass them straight to
  `executions.create(action_id, ExecutionCreateRequest(decision_id=…, …))`. They are
  `None` on `decisions.evaluate` (`POST /evaluate` is preview — nothing is persisted).
- `default_project_id` is applied to the live `executions` resource (and the
  future `approvals` resource). It is intentionally **not** attached to
  `/decisions` or `/evaluate` payloads:
  the Phase-0 engine `Action` schema has no `project_id` field and rejects unknown
  fields, so injecting it would produce `invalid_action`.
- This is v0.1: synchronous only. An async client is out of scope.
