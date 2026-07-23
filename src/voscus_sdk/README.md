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

`decisions` is end-to-end functional against today's server. The `approvals` and
`executions` resources are **client contract complete** — request building and
response parsing are implemented and unit-tested against mocked responses — but
their **server routes do not exist yet**. Calling them against a live server
returns `404`, which the SDK raises as `VoscusNotFoundError`.

| Resource | Method | Intended endpoint | Status |
|---|---|---|---|
| `decisions` | `create(action, *, idempotency_key=None)` | `POST /decisions` | **Live** — evaluates + persists |
| `decisions` | `evaluate(action)` | `POST /evaluate` | **Live** — preview, no persistence |
| `approvals` | `list(*, project_id=None, status=None)` | `GET /approvals` | Requires a future server route |
| `approvals` | `get(approval_id)` | `GET /approvals/{id}` | Requires a future server route |
| `approvals` | `approve(approval_id, *, reviewer, …)` | `POST /approvals/{id}/approve` | Requires a future server route |
| `approvals` | `reject(approval_id, *, reviewer, …)` | `POST /approvals/{id}/reject` | Requires a future server route |
| `executions` | `create(action_id, request)` | `POST /actions/{id}/executions` | Requires a future server route |
| `executions` | `get(execution_id)` | `GET /executions/{id}` | Requires a future server route |
| `executions` | `authorize/start/complete/fail/cancel/reconcile(execution_id, …)` | `PATCH /executions/{id}` | Requires a future server route |
| `executions` | `retry(execution_id)` | `POST /executions/{id}/retry` | Requires a future server route |

## Exceptions

All errors subclass `VoscusError`. Transport failures raise
`VoscusConnectionError` / `VoscusTimeoutError`; API error envelopes map by
`(status, code)` to `VoscusAuthenticationError`, `VoscusValidationError`,
`VoscusPolicyNotLoadedError`, `VoscusRateLimitError`, `VoscusNotFoundError`,
`VoscusConflictError` (and `VoscusIdempotencyConflictError`),
`VoscusExecutionTransitionError`, `VoscusServerError`, and
`VoscusServiceUnavailableError`. Each API error carries `status_code`, `code`,
and `request_id`.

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

- `default_project_id` is applied to the (future) approvals/executions resources.
  It is intentionally **not** attached to `/decisions` or `/evaluate` payloads:
  the Phase-0 engine `Action` schema has no `project_id` field and rejects unknown
  fields, so injecting it would produce `invalid_action`.
- This is v0.1: synchronous only. An async client is out of scope.
