# HTTP API Reference

Voscus Core exposes a small set of Flask routes. This document covers the
request/response contract, trust model, error shape, and operational
conventions shared across them.

---

## Routes overview

| Route | Method | Auth | Persists? | Purpose |
|---|---|---|---|---|
| `/health` | GET | none | no | Liveness/readiness probe |
| `/decisions` | POST | agent API key | **yes** | Authenticated, audited evaluation (agent self-report) |
| `/evaluate` | POST | agent API key | **no** | Unverified preview evaluation |
| `/sessions` | POST | agent API key | **yes** | Create or replay an ACTIVE persistent session |
| `/sessions/{session_id}` | GET/PATCH | owning agent API key | read/**yes** | Fetch or terminally complete a session |
| `/sessions/{session_id}/runs` | POST | owning agent API key | **yes** | Create or replay a RUNNING child run |
| `/runs/{run_id}` | GET/PATCH | owning agent API key | read/**yes** | Fetch or terminally complete a run |
| `/actions/{action_id}/executions` | POST | agent API key | **yes** | Create a PENDING execution for an action |
| `/executions/{execution_id}/lease` | POST | owning agent API key | **yes** | Claim authorized work and receive a fencing token |
| `/executions/{execution_id}/lease/heartbeat` | POST | owning agent API key | **yes** | Renew the current fenced worker lease |
| `/executions/{execution_id}` | PATCH | agent API key | **yes** | Apply one execution lifecycle transition |
| `/executions/{execution_id}` | GET | agent API key | no (read) | Fetch one execution record |
| `/projects` | POST | named operator | **yes** | Provision a Project and bind its caller-facing key |
| `/projects` | GET | named operator | no (read) | List every Project in the deployment |
| `/projects/{project_id}` | GET | named operator | no (read) | Fetch one Project and its keys |
| `/projects/{project_id}/sessions` | GET | named operator | no (read) | Sessions in the Project **across all agents** |
| `/projects/{project_id}` | PATCH | named operator | no (convergent) | Update `name`/`description`/`metadata`; `status` is refused |
| `/projects/{project_id}/archive` | POST | named operator | no (convergent) | Archive: retention, never deletion. No request body |
| `/recovery/operations` | GET | named operator + owning agent keys | no (read) | List UNKNOWN/stuck operations in one project scope |
| `/recovery/operations/{operation_ref}` | GET | named operator + owning agent keys | no (read) | Inspect safe recovery evidence |
| `/recovery/operations/{operation_ref}/evidence` | GET | named operator + owning agent keys | no (read) | Obtain a fresh server-owned provider evidence descriptor |
| `/recovery/operations/{operation_ref}/reconcile` | POST | named operator + owning agent keys | no redispatch | Probe UNKNOWN or conservatively disposition an expired owner |
| `/recovery/operations/{operation_ref}/resolve` | POST | named operator + owning agent keys | **yes** | Atomically resolve execution and ledger from bounded evidence |
| `/github/operations` | POST | agent API key | **yes** | Execute one typed, governed GitHub mutation with server-owned credentials |
| `/filesystem/operations` | POST | agent API key | **yes** | Execute one typed operation in the server-owned workspace |
| `/shell/operations` | POST | agent API key | **yes** | Execute one argv-only command through the guarded shell |
| `/git/operations` | POST | agent API key | **yes** | Execute one structured commit or push through guarded Git |
| `/webhooks/github` | POST | GitHub HMAC signature | **yes** | Verified, connector-observed evaluation |
| `/admin/reload-policy` | POST | admin key | no | Hot-reload the active policy file |

---

## Guarded filesystem, shell, and Git operations

`POST /filesystem/operations`, `/shell/operations`, and `/git/operations` expose
the existing guarded facades as authenticated remote executors. All require a
printable `Idempotency-Key`; the project key is bound into the opaque outer
operation key. The server owns the workspace root, policies, executable and remote
allowlists, Git binary, audit store, and approval records. Those configuration
fields are not accepted or disclosed by the routes.

The filesystem family supports `read`, `write`, `delete`, `mkdir`, `rename`, and
`move`; bytes use strict base64. Shell supports only `run` with argv, never a raw
command string. Git supports structured `commit` and one-update `push`; raw argv,
URLs, credentials, and arbitrary Git subcommands are rejected. Operations delegate
to the canonical facades, retaining one preflight, policy, approval, execution,
audit, and outer-replay path.

An escalation returns `409 approval_pending` with `approval_id`. After an
authenticated operator resolves it, repeat the exact request, project, and key
with that approval ID. If the workspace is unconfigured the routes return 503;
shell additionally requires its server-owned stable HMAC key. There is no
unguarded HTTP fallback.

---

## Session and run lifecycle

**Project update and archive carry no `Idempotency-Key`.** Both are
state-convergent — a repeated `PATCH` with the same body converges on the same
row, and archive is guarded by `WHERE status = 'active'` — so there is no
duplicate-creation risk to protect against, and requiring the header without a
durable ledger behind it would be theater. A request that changes nothing returns
200 and emits no audit event. `POST /projects` keeps its required key.

**Session and Run completion replay is identified by the idempotency key, not by
the resulting status.** Re-asserting a terminal status under a *new* key is a new
request and returns `409 invalid_lifecycle_transition`; an exact replay on the
original key returns the stored record and emits no second event. A replay is
answered before evidence and transition validation, so a record written before a
later rule still replays.

**`POST /sessions` resolves authorization before its replay lookup**, so an exact
replay after the agent's grant is revoked returns `404`, matching the other three
lifecycle methods.

**Timestamps are UTC instants in one wire form.** Every timestamp on every
response is ISO 8601 with an explicit `+00:00` offset — `2026-01-01T12:00:00+00:00`.
`Z` is accepted on input and never emitted. A value with no offset is never
returned, so a client never has to guess a timezone.

Values are **converted** to UTC, not relabelled: send `2026-01-01T07:00:00-05:00`
and reads come back as `2026-01-01T12:00:00+00:00`. The instant is unchanged, so
two responses describing the same moment are always byte-identical and safe to
compare or sort as strings.

> **Announced change.** `GET /approvals` (`requested_at`, `responded_at`,
> `expires_at`), `GET /approvals/{id}` (timeline `timestamp`) and
> `GET /projects/{id}/sessions` (`started_at`, `ended_at`) previously returned
> the stored value verbatim. Those particular columns are written by SQLite's
> `DEFAULT CURRENT_TIMESTAMP` and are stored as `2026-01-01 12:00:00` — space
> separated, with **no offset at all**. They now emit the canonical form. Stored
> data is unchanged; only serialization moved.

Timestamps are **server-generated**. A caller-supplied `started_at` on a
lifecycle request is refused as an unknown field rather than recorded as truth.

**Identifiers are server-generated and opaque.** `project_id`, `session_id`,
`run_id`, `action_id`, `decision_id`, `approval_id` and `execution_id` are minted
by Voscus and are stable for the life of the record — none can be rewritten.
Treat them as strings: do not parse a UUID version out of them, and do not assume
two entities use the same generator. `approval_id` is the API name for the
persisted `escalation_id`. `project_id` is not `project_key`: the key is what an
agent presents, the id is the durable subject, and several keys may resolve to
one Project.

**Session and Run responses carry `last_activity_at`.** It answers "when did
governed work last happen here?" and is **derived from committed Voscus records**
— Session and Run transitions, linked Actions and Decisions, approval requests
and resolutions, and Execution transitions. It is not stored and cannot be set:
nothing a caller sends contributes to it, including metadata, the reserved
`voscus.*` provenance keys, and the `timestamp` field inside a submitted Action.

Work that leaves no durable record does not move it — a refused request, a
rolled-back write, or an exact idempotent replay all leave it exactly where it
was. Neither do purely operational events: reconciliation retries against an
`unknown` Execution and lease heartbeats are excluded on purpose, so a stalled
operation cannot look perpetually active. Archiving a Project does not change it.

`last_activity_at` is `null` only for a record with no activity at all, and its
resolution is bounded by the coarsest contributing column (some are stored to
whole seconds), so two events in the same second may report the same value.

**Run responses carry a derived `duration_seconds`.** It is
`(completed_at - started_at).total_seconds()`, or `null` when either endpoint is
missing — a running Run has no end, a reserved PENDING Run has no start. Nothing
is stored, so there is no second value that can drift from the timestamps.

**Run responses carry explicit failure evidence.** Every Run body — from
`POST /sessions/{id}/runs`, `GET /runs/{id}` and `PATCH /runs/{id}` alike —
includes `failure_code` and `failure_summary`.

`failure_code` is server-set and, when present, is always the constant
`"reported_failed"`. It identifies the **source** of the failure report — an
agent reported this Run as failed — and is **not a causal category**. It is not
an error taxonomy and must not be branched on as one; a future taxonomy would
arrive as a separate field rather than by widening this one.

`failure_summary` is populated **only** for `failed`, where it repeats the
required `summary`. Every other status leaves both fields `null`, including
`cancelled` — a cancelled Run states its reason in `summary`, which is required
for it. So the two fields are not interchangeable: `summary` is "the reason this
Run ended" for both required-reason statuses, while `failure_summary` marks the
narrower fact that the ending was a reported failure.

**Run metadata reserves the `voscus.*` namespace** for three observational
provenance keys: `voscus.sdk_version` (populated by the SDK), `voscus.framework`
and `voscus.environment` (caller-supplied). Any other `voscus.*` key is refused
with `400 invalid_request`. The values are self-reported and never used for
authorization, policy, lifecycle state, idempotency identity, or hierarchy
validation — and they are excluded from the Run creation fingerprint, so a retry
issued after an SDK upgrade still replays rather than conflicting.

Two distinct rules apply, and only the first is a vocabulary. The **set of keys**
is closed: those three and nothing else. The **values** of `voscus.framework` and
`voscus.environment` are open bounded *labels*, validated for shape only —
`[a-z0-9._-]+` in full, plus a length cap. `production`, `staging` and `ci` are
conventions, not an allowlist, so `qa`, `preprod` or a per-tenant name are all
accepted. Matching is whole-string with no newline exemption, so a value carrying
a line break — including a single trailing one — is refused with `400
invalid_request` rather than stored.

**Completing a Run** requires a non-empty `summary` for `failed` and `cancelled`
(`400 invalid_request` otherwise); `succeeded` and `timed_out` do not.
`failure_code` is server-set and appears only on `failed`. A **PENDING** Run
cannot be completed (`409 invalid_lifecycle_transition`); it remains readable.

Error codes added with the Project lifecycle: `project_archived` (409, a new
Session under an archived Project), `session_has_running_runs` (409, completing a
Session whose child Run is still open), `project_state_conflict` (409, a lost
archive race).

#### Completing and cancelling a Session

Three ways in, one operation:

| Request | Meaning |
|---|---|
| `POST /sessions/{id}/complete` | terminal `completed`; optional `summary` |
| `POST /sessions/{id}/cancel` | terminal `cancelled`; `summary` **required** |
| `PATCH /sessions/{id}` | any terminal status, named in the body |

`PATCH` is unchanged and keeps working for every terminal status. It is
**deprecated for `completed` and `cancelled` only**, where the explicit routes
say the same thing without letting a caller type the wrong status into a body;
`failed` and `expired` have no explicit route and stay on `PATCH`.

**The three replay against each other.** The completion identity is
(`session_id`, status, `summary`) and does not include the route, so the same
`Idempotency-Key` retried through a different route returns the stored outcome
rather than `409`. The same key with a different `summary` is still
`409 idempotency_conflict`, whichever route sends it.

Both explicit routes require `Idempotency-Key` and return `200` for a new
transition and for a replay alike. Their bodies are read identically:

| Body | Result |
|---|---|
| absent, or `{}` | accepted (`/complete` only — `/cancel` needs its reason) |
| `{"summary": "..."}` (≤4096) or `{"summary": null}` | accepted |
| a JSON object sent with no `Content-Type` | accepted |
| malformed JSON | `400 invalid_json` |
| JSON `null`, an array, or a scalar | `400 invalid_request` |
| any key other than `summary`, including `status` | `400 invalid_request` |

A `status` key is **refused, never ignored**: a caller sending
`{"status": "failed"}` to `/complete` believes something untrue, and a `200`
would confirm it. `/cancel` requires a `summary` that is non-empty after
stripping; only the emptiness check strips, and the caller's exact bytes are
what gets stored and fingerprinted.

Validation order matches `PATCH`: credentials → project-key header →
`Idempotency-Key` → body → Project resolution → ownership → replay → evidence →
transition → guards. So a malformed body is reported before an ungranted
Project, while a *valid* body under an ungranted Project is the usual
non-disclosing `404`.

**`409 session_has_open_executions`** — a Session cannot be declared
`completed` while any Execution in it is unresolved: `pending`, `authorized`,
`executing`, `timed_out` or `unknown`. The last two are *unresolved rather than
finished* — reconciliation may still settle them — so treating them as done
would let a Session claim an outcome the system does not know yet. An Execution
counts as being in the Session when its own `session_id` names it, when its
`run_id` names one of the Session's Runs, **or** when its Action belongs to the
Session; the Action path is the one ordinary traffic uses, because
`POST /executions` sets only `project_id`. The refusal names no execution id,
since this check deliberately sees more than the caller can list.

Cancelling, failing and expiring are **not** gated by either guard: they claim
no success. None of them cascades — child Runs and Executions keep their own
state and stay independently closable afterwards.

`POST /sessions`, `PATCH /sessions/{id}`, `POST /sessions/{id}/runs`, and
`PATCH /runs/{id}` require agent authentication and `Idempotency-Key`. An optional
`X-Voscus-Project-Key` carries the project KEY (the legacy `X-Voscus-Project-ID`
spelling is a deprecated alias; sending both with different values is a `400`
`conflicting_project_headers`). The key is resolved to a durable `project_id`,
which is what ownership is checked against; the key itself scopes only the
idempotency namespace. GET routes
require the same authenticated agent and project scope; a cross-agent or
cross-project lookup returns the same non-disclosing 404 as a missing resource.

Session creation accepts `agent_name` and optional `metadata`. Run creation accepts
`objective` and optional `metadata`. Metadata is bounded by the canonical domain
model and passes the credential-material gate before persistence. Caller-supplied
ids, ownership, timestamps, and lifecycle state are not accepted.

Sessions transition only from `active` to `completed`, `failed`, `cancelled`, or
`expired` (`failed` requires a `summary`, stored as `failure_summary`). Runs begin in
`running` and may transition once to `succeeded`, `failed`, `cancelled`, or
`timed_out`. Repeating the same intent/key replays the server record without
changing terminal timestamps; contradictory terminal transitions return 409.
Concurrent creators serialize the key claim before insertion, producing one
canonical record.

`POST /decisions` may additionally carry `session_id` and `run_id`. The server
verifies authenticated ownership, project scope, parent/child relationship, and
active lifecycle before evaluating. Action and decision hierarchy fields are linked
in the same transaction as decision persistence. `/evaluate` remains an unlinked
preview and rejects those fields.

`POST /decisions` requires a printable ASCII `Idempotency-Key` of at most 256
characters. Generate the key before the first attempt and reuse it after a timeout
or lost response. The same key and semantic request replay the persisted response;
changing the request under the same key returns `409 idempotency_conflict`.

---

## POST /github/operations

Executes one of seven closed, typed GitHub operations through the production
gateway. The server owns the GitHub credential, repository allowlist, destination
URL, HTTP method, headers, policy, approval state, execution lease, and mutation
dispatch. A caller cannot supply any of those values.

The route requires agent authentication and a printable ASCII `Idempotency-Key`
(maximum 256 characters). An optional `X-Voscus-Project-Key` scopes the durable
operation ledger. Reuse the same key, actor, project, and request after a lost
response or after resolving an approval; changing the request under the same key
returns `409 idempotency_conflict`.

```json
{
  "operation": "delete_branch",
  "repository": "octocat/hello-world",
  "branch": "feature",
  "expected_sha": "0123456789abcdef0123456789abcdef01234567"
}
```

Supported operations are `create_pull_request`, `update_pull_request`,
`merge_pull_request`, `delete_branch`, `update_repository_content`,
`trigger_workflow`, and `create_release`. Each accepts only its typed fields;
unknown fields, caller tokens, headers, raw URLs, and raw HTTP payloads are rejected
before the gateway runs. Repository content is supplied as strict
`content_base64`; decoded bytes remain ephemeral and are not written to governance
records.

An ESCALATE decision is non-blocking at the HTTP boundary. The first call persists
the action, decision, and approval, then returns `409 approval_pending` with
`approval_id`, `action_id`, and `decision_id`. An unresolved retry returns that same
approval without dispatch. After an authenticated operator resolves it, retrying the
same request and key resumes the fenced operation; terminal replay returns the saved
safe result and never calls GitHub twice.

The route is available only when both `VOSCUS_GITHUB_TOKEN` and
`VOSCUS_GITHUB_ALLOWED_REPOSITORIES` are configured. Otherwise it returns
`503 github_gateway_unavailable`; there is no credentialless or unrestricted
fallback. See [github-gateway.md](github-gateway.md).

---

## POST /evaluate

Evaluates a caller-supplied `Action` through the canonical policy → risk →
blast-radius → decision → explanation pipeline and returns the result. Nothing
is written to the database.

> **`/evaluate` evaluates caller-supplied actions as unverified preview
> input. It does not authenticate connector observations. Authenticated
> GitHub webhook evaluation uses the verified webhook ingestion path.**

### Auth

Agent API key — same header set and key set as `/decisions`. Present the key
as **either** `Authorization: Bearer <agent key>` (canonical, used by the
`voscus_sdk` client) **or** the legacy `X-Voscus-API-Key: <agent key>` header.
See [Authentication (agent API key)](#authentication-agent-api-key) under
"Shared conventions" for the precedence and conflict rules. The authenticated
agent's id must match `action.agent_id`.

### Request

```http
POST /evaluate
Content-Type: application/json
Authorization: Bearer <agent key>
X-Request-ID: <optional, printable ASCII, <= 128 chars>
```

```json
{
  "action": { "...": "canonical Action fields — see schemas/action.schema.json" },
  "request_id": "optional-string, used only when X-Request-ID header is absent"
}
```

The top-level request body accepts **exactly** `action` and `request_id` — an
allowlist, not a denylist. Any other top-level field (`facts_source`,
`observation`, `decision`, `risk_scores`, `blast_radius`, `policy_set`,
`policy_version`, `escalation`, or anything else) is rejected with
`400 invalid_request`. The server derives every evaluation field itself;
callers cannot select a decision, inject risk data, or choose a policy.

Fields inside `action.payload` are never trusted for risk or blast-radius
calculations — a caller claiming `"users_affected": 500000` or
`"environment": "production"` in the payload has no effect on the result.

**`action.id` is server-assigned.** Any `id` supplied inside `action` is ignored:
the server generates a fresh UUID as the persisted `action_id` (the audit trust
anchor), so a replayed or colliding id cannot corrupt or reject a record. The
`action_id` is not returned in the response — correlate a request to its stored
record via `request_id` (echoed in every response and recorded in the audit log).
The agent's declared `action.timestamp` is kept as an advisory field; the trusted
server ingestion time is `actions.created_at`.

### Response — 200

The canonical `EvaluationResult` serialization, plus `request_id`:

```json
{
  "decision": "ALLOW",
  "triggered_rules": [],
  "risk_scores": {
    "security_risk": 0.0,
    "operational_risk": 0.0,
    "compliance_risk": 0.0,
    "financial_risk": 0.0,
    "overall_risk": 0.0,
    "weights": { "security": 0.15, "operational": 0.8, "compliance": 0.05, "financial": 0.0 }
  },
  "blast_radius": {
    "scope": "team",
    "affected_systems": ["github"],
    "affected_users": null,
    "is_reversible": true,
    "recovery_difficulty": "easy",
    "recovery_time_minutes": 30,
    "human_summary": "This action affects 1 system(s): github. Scope is team. Estimated affected users: unknown. Recovery is easy and expected to take 30 minutes.",
    "version": "1.0",
    "calculation_source": "heuristic"
  },
  "explanation": "Allowed because no blocking policy matched and overall risk is within threshold",
  "policy_decision": "ALLOW",
  "risk_threshold_triggered": null,
  "policy_version": "2026.06.09",
  "payload_scan_stop_reason": null,
  "reasons": [],
  "rich_explanation": {
    "triggered_rule": null,
    "relevance": "No policy rule directly triggered. The explanation is derived from risk assessment and blast-radius context.",
    "blast_radius_summary": "This action affects 1 system(s): github. Scope is team. Estimated affected users: unknown. Recovery is easy and expected to take 30 minutes.",
    "recommended_action": "Proceed with the action.",
    "narrative": "Agent is modifying repo:org/project. This action is within current policy and risk bounds. Decision: ALLOW. Therefore: Proceed with the action.",
    "version": "1.0",
    "source": "template"
  },
  "facts_source": "unverified_input",
  "request_id": "178270e7-6e81-4e7d-b0c6-8955d1fadf2e"
}
```

(Captured from a real `POST /evaluate` call against the test-owned policy
fixture — field values will differ for other actions/policies, but the shape
is exact.)

Notes:

- **`decision`** always uses the canonical vocabulary — `ALLOW`, `WARN`,
  `ESCALATE`, `BLOCK`. Never the legacy `REQUIRE_APPROVAL`.
- **`blast_radius.affected_users`** is nullable. `null` means unknown user
  impact — a webhook or a caller-supplied action cannot prove how many users
  are affected. It is never rendered as a fabricated `0`.
- **`facts_source`** is always `"unverified_input"` on this endpoint (see
  Trust Model below). It is present on every successful response.
- There is **no separate `escalation` object**. Escalation is expressed
  entirely through `"decision": "ESCALATE"` plus `triggered_rules` /
  `reasons`; the canonical `EvaluationResult` has no such field, and this
  endpoint does not fabricate one.

### Trust model

`/evaluate` calls the engine with:

```python
evaluate_action(
    action=action,
    policy_set=policy_set,
    observation=None,
    facts_source=UNVERIFIED_INPUT,
)
```

`observation` is always `None` — the endpoint never constructs a
`ConnectorObservation` from request data, and `facts_source` is always
`"unverified_input"`, never `"connector_observed"`. This is not merely a
label: the normalized `Action` itself remains low-trust input and still
affects structural safeguards (e.g. the `data_mutate` / `permission_grant`
action-type escalation floor) and policy evaluation — a caller cannot use
`/evaluate` to get an authoritative, connector-observed result. Authenticated
GitHub webhook evaluation (with a real `ConnectorObservation` and
`facts_source="connector_observed"`) goes through the `POST /webhooks/github`
ingress, not this route.

### Status codes

| Status | Code | When |
|---|---|---|
| 200 | — | Evaluation completed |
| 400 | `invalid_json` | Body missing, empty, or malformed JSON |
| 400 | `invalid_request` | Non-object body; missing `action`; unsupported top-level field |
| 400 | `invalid_action` | `action` failed canonical validation — message is always the generic `"The action payload is invalid"`, never the raw validation exception text |
| 400 | `invalid_request_id` | `X-Request-ID` header or body `request_id` is malformed |
| 400 | `conflicting_auth` | Both `Authorization: Bearer` and `X-Voscus-API-Key` are present with **different** values |
| 401 | `missing_api_key` | Neither `Authorization: Bearer` nor `X-Voscus-API-Key` credentials were supplied |
| 401 | `invalid_auth_scheme` | An `Authorization` header is present but does not use the `Bearer` scheme |
| 403 | `invalid_api_key` | Key does not match any configured agent |
| 403 | `agent_id_mismatch` | Authenticated agent does not match `action.agent_id` |
| 413 | `payload_too_large` | Body exceeds `VOSCUS_MAX_CONTENT_LENGTH` |
| 415 | *(Werkzeug default)* | No `Content-Type` header at all — inherited framework behavior, shared with `/decisions`; not a Voscus-defined contract |
| 503 | `policy_not_loaded` | No policy provider configured, or the current snapshot is unavailable |
| 500 | `evaluation_error` | A known engine or policy-loading failure — the validated action could not be evaluated (sanitized; exception message never included) |
| 500 | `internal_error` | An unexpected application failure — caught by the global exception handler (sanitized; exception message never included) |

Every response — success or error — carries `request_id` in the JSON body.

**When there is no response at all** — DNS failure, connection refusal, a
connect/read timeout, a malformed body, or a `502`/`503`/`504` from the router —
the client must fail closed. None of those may be read as ALLOW, WARN, approval,
or success. The rules, the health-endpoint semantics (`/health` vs
`/router-health`), and the retry contract are normative in
**[Outage behavior](outage-behavior.md)**.

### Request-ID behavior

Same convention as `/decisions`: `X-Request-ID` header is validated
(printable ASCII, ≤ 128 chars) and echoed back in the JSON body as
`request_id`. If the header is absent, an optional body `request_id` field is
used instead (same validation); if neither is present, a fresh UUID4 is
generated. There is **no response header** for the request id — it is a body
field only.

### Request size

Governed by `VOSCUS_MAX_CONTENT_LENGTH` (`MAX_CONTENT_LENGTH` in Flask config;
default 1 MiB). Oversized bodies return `413 payload_too_large` before the
body is parsed.

### Logging and redaction

Every completed `/evaluate` request produces exactly one structured
`voscus.evaluate.request_completed` log record containing: request id, route,
method, HTTP status, and — when available — action id, action type, decision,
policy version, facts source, and the stable error code. This holds for
*every* response shape, including auth failures, validation failures, `413`,
`503`, sanitized `500`s, and unexpected errors reaching the global exception
handler.

**Never logged:** the request body, the action payload, the response body,
API keys, tokens, or raw exception messages/tracebacks. Known engine and
policy-loading failures log only the exception **class name**
(`exception_type`), never `str(exc)`. This redaction guarantee is enforced by
a global `Exception` handler that intercepts before Flask's default exception
logging, so it also covers exceptions the route itself doesn't catch.

### Preview vs. audited evaluation

`/evaluate` never calls `persist_evaluation`. No row is written to `actions`,
`decisions`, `escalations`, or `audit_log`. If you need a durable, audited
record — including for GitHub webhook automation — use `POST /decisions` (agent
self-report) or `POST /webhooks/github` (verified, connector-observed), not
`/evaluate`.

Because `/decisions` persists, its 200 response additionally carries the
server-assigned identifiers of the stored records:

```json
{ "decision": "ESCALATE", "…": "…", "action_id": "<uuid>", "decision_id": "<uuid>",
  "approval_id": "<uuid>", "request_id": "req_…" }
```

`action_id`, `decision_id` and `approval_id` are taken directly from the persist
result (never re-queried or fabricated) and are returned for **every** outcome
(ALLOW/WARN/ESCALATE/BLOCK). `approval_id` is the pending approval an
`ESCALATE` decision created and is `null` for every other outcome — it is
non-null **if and only if** `decision` is `ESCALATE`. Poll it with
`GET /approvals/{approval_id}` (the SDK's `approvals.wait`) and use `action_id`
to create an execution (`POST /actions/{action_id}/executions`) without any
out-of-band lookup. An idempotent replay returns the same identifiers.
`/evaluate` responses do **not** include these fields (nothing is persisted, so
there is no `decision_id` or approval).

---

## POST /webhooks/github

Verified GitHub webhook ingress. This is the **only** endpoint that produces
authoritative `connector_observed` decisions: it authenticates the delivery via
its HMAC signature, evaluates the event with the connector's trusted
`ConnectorObservation`, and persists a durable, audited decision.

### Authentication

The `X-Hub-Signature-256` HMAC over the exact raw request body — computed with
`VOSCUS_GITHUB_WEBHOOK_SECRET` — is the **sole** authenticator (no
`X-Voscus-API-Key`). If the secret is unset, the endpoint is unavailable
(`503 webhook_not_configured`); it is never open.

### Request

Send GitHub's raw webhook delivery with its standard headers:

| Header | Purpose |
|---|---|
| `X-Hub-Signature-256` | `sha256=<hmac>` over the raw body (required) |
| `X-GitHub-Event` | event type (`push`, `pull_request`, `create`, `delete`) |
| `X-GitHub-Delivery` | GitHub's per-delivery id (used for idempotency) |

Supported events: `push`, `pull_request`, `create`, `delete` (see
[connectors/github.md](connectors/github.md)). Any other event type is
acknowledged and skipped.

### Responses

| Status | `status` / `code` | When |
|---|---|---|
| 200 | `processed` | Verified, evaluated, and persisted. Body: `status`, `decision`, `action_id`, `facts_source` (`"connector_observed"`), `request_id` |
| 200 | `duplicate` | Idempotent retry — this delivery was already processed; no new record. Body: `status`, `action_id`, `request_id` |
| 200 | `ignored` | Verified but unsupported event type; nothing persisted |
| 400 | `invalid_webhook` | Malformed JSON, non-object body, invalid delivery id, or a missing required GitHub field |
| 401 | `invalid_signature` | Missing, malformed, or mismatched signature (one sanitized message) |
| 413 | `payload_too_large` | Body exceeds `MAX_CONTENT_LENGTH` |
| 500 | `evaluation_error` / `persistence_error` | Sanitized engine or persistence failure — nothing partially persisted |
| 503 | `webhook_not_configured` | `VOSCUS_GITHUB_WEBHOOK_SECRET` is not set |

### Idempotency & replay

GitHub delivers at-least-once. The connector derives a deterministic `action_id`
from the delivery id, so a retried delivery is detected at the database and
returns `200 duplicate` with no duplicate record. Signature verification proves
**body authenticity, not freshness**: a richer replay-window (verified-body
fingerprint + receipt time + a bounded per-configuration dedup window — the
verifier already exposes `body_fingerprint`) is a Phase 1 follow-up.

---

## Executions

The execution routes expose the canonical execution lifecycle owned by
`ExecutionService` (the single authoritative state machine). Routes validate
request structure, agent+action ownership, and cross-resource linkage, then
delegate every state change to the service — they never fabricate state or
reproduce the transition matrix. Authentication uses the same agent API key as
`/decisions`; **ownership** is derived from the target action's `agent_id` (the
authenticated agent must own the action).

Request IDs are **header-only** (`X-Request-ID`); a body `request_id` is rejected
as an unknown field. All responses are a flat execution JSON object plus a
top-level `request_id` (the HTTP envelope id).

### POST /actions/{action_id}/executions — create (201, replay 200)

Creates a `PENDING` execution. Body:

```json
{ "executor_type": "claude_code", "executor_id": "tool-call-123",
  "decision_id": "<uuid>", "approval_id": "<uuid|omitted>",
  "project_id": "<uuid|omitted>", "metadata": { } }
```

- **Required:** `executor_type`, `executor_id`, `decision_id`. **Optional:**
  `approval_id`, `project_id`, `metadata`. Any other top-level field → `400 invalid_request`.
- **Linkage (validated before insert):** `decision.action_id` must equal the path
  `action_id` (else `409 decision_action_mismatch`); a supplied `approval_id` must
  belong to the decision (`409 approval_decision_mismatch`); a supplied `project_id`
  must match the canonical action/decision project when present (`409 project_mismatch`),
  or, when none exists, must reference an existing project (`404 project_not_found`).
- **Idempotency:** an `Idempotency-Key` header dedups on `(project_id, key)` — the
  same key + same request returns the existing execution (**200**, `Location` set);
  the same key + a materially different request → `409 idempotency_conflict`.
- **Response:** `201 Created` (new) or `200 OK` (idempotent replay), both with a
  `Location: /executions/{execution_id}` header and the canonical execution body.
- **Required key:** `Idempotency-Key` must be printable ASCII and at most 256
  characters. Missing/blank keys return `400 idempotency_key_required`; malformed
  keys return `400 invalid_idempotency_key`.
- **Attempt identity:** a Decision owns at most one root Execution, and a retry
  parent owns at most one direct retry child. A different key cannot fork either
  logical attempt; it returns `409 execution_attempt_conflict`. Re-evaluate the
  Action to obtain a new Decision when a genuinely new root attempt is intended.

### PATCH /executions/{execution_id} — transition (200)

Applies exactly one transition, selected by the `transition` verb:

```json
{ "transition": "complete", "succeeded": true,
  "result_summary": "…", "result_reference": "commit:abc" }
```

| `transition` | Extra fields | Effect |
|---|---|---|
| `authorize` | — | PENDING → AUTHORIZED (spends the Approval for ESCALATE — see below) |
| `start` | — | AUTHORIZED → EXECUTING |
| `complete` | `succeeded`(=true), `result_summary?`, `result_reference?`, `observed_effects?` | EXECUTING → SUCCEEDED |
| `fail` | `succeeded`(=false), `failure_code`, `failure_summary?`, `observed_effects?` | → FAILED |
| `cancel` | `cancellation_reason?` | PENDING/AUTHORIZED → CANCELLED |
| `confirm_cancelled` | `cancellation_reason?` | EXECUTING → CANCELLED |
| `mark_timed_out` | — | EXECUTING → TIMED_OUT |
| `mark_unknown` | — | EXECUTING → UNKNOWN |

- The body carries **no** `expected_status`; compare-and-swap is server-owned.
  `operation`/`expected_status` and any field not listed for the verb → `400 invalid_request`.
- `succeeded` (sent by the SDK for complete/fail) must corroborate the verb —
  `complete`+`succeeded=false` or `fail`+`succeeded=true` → `400 invalid_request`.
- **Transition-time `metadata` is not supported** (metadata is create-only), and
  `mark_timed_out`/`mark_unknown` accept no result/evidence fields — such fields → `400`.
- `reconcile` is not an agent transition. An agent cannot declare the outcome
  of its own uncertain mutation; attempts return `400 invalid_request`.
- **Idempotency:** transitions are **CAS-protected but not `Idempotency-Key`
  deduplicated**. A repeated request after a successful but unobserved response may
  return a transition conflict (`409 invalid_execution_transition` /
  `409 stale_execution_state`) rather than replaying the original response.
- `start`, `complete`, `confirm_cancelled`, `mark_timed_out`, `mark_unknown`,
  and `fail` from `EXECUTING` require a nested server-issued lease reference:
  `{"lease":{"lease_owner":"...","fencing_token":1}}`. Missing references
  fail with `400 execution_lease_required`; stale, expired, or replaced owners
  fail with `409 execution_lease_fenced`. Pre-dispatch authorization,
  cancellation, and confirmed failure remain unleased.

#### `authorize` and single-use Approvals

**An Approval is a single-use execution authorization, not a reusable permit.**
It authorizes at most one Execution, across this API, the SDK, `AgentRuntime`,
the GitHub gateway, and the guarded executors alike.

When the Execution's Decision is `ESCALATE`, `authorize` atomically verifies the
Approval, spends it, binds it to that Execution, and applies the transition — all
in one transaction. If any part fails, all of it rolls back: the Approval stays
unspent and the Execution stays `PENDING`.

- A **second** Execution presenting the same Approval → `409
  `approval_already_consumed``. It stays `PENDING` and can neither claim a lease
  nor start.
- Re-authorizing the **same** Execution is idempotent while it is still
  `AUTHORIZED` and its binding is intact; once it is `EXECUTING` or terminal the
  answer is `409 invalid_execution_transition`.
- Concurrent callers are serialized, so exactly one wins.

`authorize` also enforces reviewer provenance, conditions, expiry, supersession,
and **policy-version binding against the currently loaded policy**. An Approval
granted under a policy that has since been reloaded fails closed with `409
approval_stale_policy`; obtain a new Decision and Approval.

A loaded policy is required only where an Approval is actually bound:

- `authorize` always resolves it — the verb exists to spend an Approval when the
  Decision is ESCALATE, and an unverifiable policy binding must fail closed.
- `POST /executions/{id}/retry` resolves it **only when the parent Decision is
  ESCALATE**, because only that retry reuses an Approval. An ALLOW or WARN retry
  never touches the policy provider and succeeds during a policy outage.

Without a loaded policy those cases return `503 policy_not_loaded` and create
nothing. Every other transition — `start`, `complete`, `fail`, `cancel`,
`confirm_cancelled`, `mark_timed_out`, `mark_unknown` — keeps working through a
policy outage so work that already ran can still be reported.

### Execution lease claim and heartbeat

`POST /executions/{execution_id}/lease` accepts one bounded printable
`lease_owner` from the owning authenticated agent. It returns `execution_id`,
`lease_owner`, `fencing_token`, `lease_expires_at`, and
`execution_deadline_at`. A different live owner receives
`409 execution_lease_busy`. Expired `AUTHORIZED` work may be claimed with an
incremented token; possibly dispatched `EXECUTING` work is never reclaimed and
returns `409 execution_outcome_unknown`.

`POST /executions/{execution_id}/lease/heartbeat` accepts exactly the nested
owner/token reference returned by claim. Renewal loads expiry/deadline state on
the server, preserves the fencing token, and never extends past the absolute
deadline. The SDK exposes `claim()` and `heartbeat()` and carries the lease
through `report_started`/`report_result`. Server-owned AgentRuntime and GitHub
connector calls heartbeat automatically on file-backed databases; external SDK
workers call `heartbeat()` for work performed outside the server process.

### GET /executions/{execution_id} — read (200)

Returns the canonical execution record only (linkage ids + stored fields). It does
**not** include the audit trail or expanded related objects. `404 execution_not_found`
when absent (or not owned by the caller: `403 agent_id_mismatch`).

### Execution error codes

| Status | code | When |
|---|---|---|
| 400 | `invalid_request` | malformed/unknown/irrelevant field, contradictory `succeeded`, invalid verb |
| 404 | `execution_not_found` / `action_not_found` / `decision_not_found` / `approval_not_found` / `project_not_found` | referenced resource absent |
| 403 | `agent_id_mismatch` | the agent does not own the action |
| 409 | `decision_action_mismatch` / `approval_decision_mismatch` / `project_mismatch` | incoherent create linkage |
| 409 | `invalid_execution_transition` | transition not allowed from the current state |
| 409 | `stale_execution_state` | a compare-and-swap lost (concurrent change) |
| 409 | `idempotency_conflict` | key reused for a materially different create |
| 409 | `approval_required` / `approval_expired` | ESCALATE authorization not satisfied |
| 403 | `execution_not_authorized` | decision disposition forbids execution |
| 409 | `approval_already_consumed` | the Approval already authorized another Execution |
| 409 | `approval_superseded` | the Approval was invalidated before being spent |
| 409 | `approval_stale_policy` | granted under a policy version that is no longer loaded |
| 409 | `approval_conditions_unsupported` | the Approval carries conditions Voscus cannot verify |
| 403 | `approval_provenance_unverified` | the reviewer was not authenticated (`identity_source`) |
| 409 | `approval_binding_mismatch` | the Approval does not bind to this Decision/Action/Execution |
| 409 | `approval_capability_unrecoverable` | spent on an Execution that has already moved on |
| 409 | `approval_rejected` / `approval_cancelled` / `approval_not_approved` | terminal non-approved status |
| 409 | `approval_not_authorizable` | the Approval cannot authorize (unclassified) |
| 409 | `reauthorization_required` | a retry cannot reuse the parent's spent or invalid Approval |
| 503 | `policy_not_loaded` | no active policy to bind the Approval against (`authorize`, and `retry` of an ESCALATE parent) |

`approval_provenance_unverified` carries 403 but is **not** an authentication
failure: the API key was accepted, and it is the Approval that cannot authorize.
The SDK maps it by code, so it surfaces as `VoscusApprovalNotAuthorizableError`
rather than `VoscusAuthenticationError`.

`retry` (`POST /executions/{id}/retry`) is implemented and requires an
`Idempotency-Key`. For an ESCALATE Decision it reuses the parent's Approval only
while that Approval is still valid **and unspent**; otherwise it returns `409
reauthorization_required` without creating an Execution row.

### Recovery operations

Recovery calls require both `X-Voscus-Admin-Key` for a named entry in
`VOSCUS_OPERATOR_KEYS` and the owning agent credential via `Authorization:
Bearer` or `X-Voscus-API-Key`. The legacy shared admin credential is refused.
An absent project key selects only the default project bucket; a
present value selects exactly that project. Cross-principal and cross-project
lookups return 404.

Responses use an opaque `operation_ref`; the caller's operation key is never
returned. The list covers both the canonical operation ledger and the separately
leased GitHub gateway ledger. GitHub references use a `gh_` prefix and migration
024 scopes their uniqueness to `(principal_id, project_id, idempotency_key)`;
historical unlinked rows are isolated in an unreachable legacy scope. Resolution
accepts only `outcome`, `reason`, and a bounded evidence
descriptor containing exactly `source`, `reference`, `observed_at`, and a
64-character SHA-256 `digest`. The reason itself is not persisted—only its
digest. Before any terminal transition, the server-owned
`VOSCUS_RECOVERY_EVIDENCE_VERIFIER` callable must attest the descriptor and
return its verifier identity. An absent verifier returns 503; rejected evidence
returns 422 and leaves both execution and ledger UNKNOWN. Operator authentication
alone is never accepted as external-state proof. Recovery never redispatches the
operation.

For an execution-linked UNKNOWN GitHub operation, `GET .../evidence` invokes the
configured verifier's read-only `inspect` operation and returns only its proposed
outcome plus the bounded descriptor. Raw provider state is never returned. The
typed operator SDK exposes this as `recovery.observe_evidence`; callers pass that
descriptor unchanged to `recovery.resolve`. Both calls require the same dual
authentication and exact external project scope. Canonical action/execution
project UUID linkage is validated separately and is never confused with that
external repository scope.

When the server has both `VOSCUS_GITHUB_TOKEN` and a non-empty
`VOSCUS_GITHUB_ALLOWED_REPOSITORIES`, the application composes the concrete
`github-read-verifier-v1`. It performs only fixed, allowlisted GitHub GETs and
attests canonical safe state for pull-request creation, updates and merges,
branch deletion, repository-content updates, release creation, and attributable
workflow runs. It compares hashes
for authored title/body/content rather than persisting or auditing those values.
Provider errors, malformed responses, stale descriptors, state drift, and
non-allowlisted repositories remain unresolved. Workflow dispatch is supported
only when the workflow file declares the required server-owned
`voscus_correlation_id` input and exact
`run-name: "voscus:${{ inputs.voscus_correlation_id }}"` contract. The gateway
persists and injects a fresh opaque correlation before dispatch. If GitHub's
response is lost, the verifier accepts only one exact workflow/ref/event/title
match; zero or multiple matches remain UNKNOWN without redispatch.

---

## Query APIs (list and detail reads)

Cursor-only unless stated. Every timestamp uses the canonical `+00:00` form; see
`### Pagination` and `### Filters` below for the shared rules.

### Agent endpoints

Credential: agent API key (`Authorization: Bearer` or `X-Voscus-API-Key`).
Scope: the authenticated `agent_id` **and** the `project_id` resolved from
`X-Voscus-Project-Key`. Both predicates are always applied; there is no
parameter that widens either. Failures are **non-disclosing**: an unknown
Project key and one the agent holds no grant for both return the same `404`.

| Endpoint | Order | Filters |
|---|---|---|
| `GET /sessions` | `started_at` ASC, `session_id` ASC | `status`, `started_from/to`, `ended_from/to` |
| `GET /runs` | `created_at` DESC, `run_id` DESC | `session_id`, `status`, `created_from/to`, `started_from/to`, `completed_from/to` |
| `GET /sessions/{id}/runs` | as `GET /runs` | as `GET /runs`; the path Session wins, and a conflicting `session_id` is `400` |
| `GET /actions` | `created_at` DESC, `action_id` DESC | `session_id`, `run_id`, `action_type`, `decision`, `risk_level`, `created_from/to` |

Default page size 50, maximum 200. Session and Run bodies carry the trusted
derived `last_activity_at`.

`agent_id` is accepted on `GET /sessions` **only when it names the
authenticated agent**, where it changes nothing — the ownership predicate has
already pinned the answer. Naming any other agent is `400 invalid_request`
rather than a silently dropped filter, which would return rows the caller did
not ask for. (The parameter narrows an *operator* read; on this surface it can
only agree or be wrong, so the SDK does not expose it.)

#### The `GET /sessions` list entry

Each entry carries the Session's own fields — `session_id`, `status`,
`started_at`, `completed_at`, `last_activity_at`, `failure_code`,
`failure_summary`, `summary` — plus a child summary:

| Field | Type | Meaning |
|---|---|---|
| `run_count` | int | Runs in this Session owned by the caller |
| `active_run_count` | int | of those, the ones still open (`pending`, `running`) |
| `action_count` | int | the caller's Actions linked to this Session |
| `decision_count` | int | Decisions on those Actions |
| `execution_count` | int | Executions reaching the Session by their own `session_id` or through their Action, counted once |
| `final_outcome` | string \| null | the Session's own terminal status, `null` while it is open |
| `active_run` | object \| null | the newest open Run owned by the caller |

`active_run` always carries `run_id`, `status`, `objective`, `started_at` and
`last_activity_at`; `objective` and `started_at` may be `null` (a reserved
PENDING Run has no start). Concurrent Runs stay fully supported — this is the
newest open Run by (`created_at`, `run_id`) DESC, never "the" Run, and
`active_run_count` reports plurality.

`final_outcome` is read from the Session row and is **never inferred from
children**: a Session whose Runs all succeeded has still not been declared
complete by anyone.

**The counts are agent-filtered; `last_activity_at` is not.** The counts answer
"what may this caller see", so another agent's Runs or Actions under a shared
Session are excluded, as are ownerless legacy rows. `last_activity_at` answers
"when was this Session last worked on", covering every trusted record whoever
wrote it — which is what lets the operator detail routes report the same
instant. The divergence is deliberate.

The counts are derived on read from the authoritative records; there is no
stored aggregate. They are computed in a fixed number of statements per page,
and, like any listing, they are not a snapshot: the page and its counts are
separate reads.

These fields appear on `GET /sessions` entries only. `POST /sessions`,
`GET /sessions/{id}` and the terminal-transition responses are unchanged.

### Operator endpoints

Credential: operator key (`X-Voscus-Admin-Key`). Scope: `project_id` from the
path, which selects the **resource**, never the caller's permission — operator
authority is deployment-wide (§10.6 D8). Consequently an absent Project is a
**named** `404 project_not_found`, unlike the agent surface.

| Endpoint | Mode | Order | Filters |
|---|---|---|---|
| `GET /projects` | dual (deprecated offset + cursor) | `created_at` ASC, `project_id` ASC | `status`, `created_from/to` (cursor mode only) |
| `GET /projects/{id}/sessions` | dual | `started_at` ASC, `session_id` ASC | `agent_id`, `status`, `started_from/to`, `ended_from/to` |
| `GET /projects/{id}/runs` | cursor only | `created_at` DESC, `run_id` DESC | `session_id`, `agent_id`, `status`, date ranges |
| `GET /projects/{id}/actions` | cursor only | `created_at` DESC, `action_id` DESC | `session_id`, `run_id`, `agent_id`, `action_type`, `decision`, `risk_level`, `created_from/to` |
| `GET /projects/{id}/sessions/{session_id}` | detail | — | — |
| `GET /projects/{id}/runs/{run_id}` | detail | — | — |

`agent_id` **narrows** an operator read; it is not the authorization. The
operator reads live on a class that accepts no agent identifier at all, so an
agent-scoped query cannot be widened by passing one.

Each entry in `GET /projects` additionally carries flat `session_count`,
`run_count`, and `action_count` fields. Each is the number of rows with that
`project_id` in the corresponding authoritative table, across all agents and
including ownerless legacy rows. An unlinked Action (`project_id IS NULL`) is
not part of any Project's count; an empty Project reports zero. These values
appear only on collection entries, not on create, update, archive, or
`GET /projects/{id}` responses. They are reconstructed on read and are not
stored metrics.

### The Action read model

An Action carries **`decisions: [...]`**, not a single Decision: every
re-evaluation appends one and there is no uniqueness constraint, so "the
Decision" would mean an arbitrary choice. They are ordered by normalized
`created_at` then `decision_id`.

`decision` and `risk_level` filter with **EXISTS** semantics — the Action
qualifies when at least one of its Decisions matches, and **all** of its
Decisions are still returned, so a filtered and an unfiltered read of the same
Action produce the same body. Both filters must be satisfied by the *same*
Decision.

`risk_level` is `low` / `medium` / `high`, derived from the engine's own
thresholds. A Decision with no `overall_risk` reports `risk_level: null` and
matches no band. A Decision whose stored risk is **malformed** is excluded from
a filtered result and causes an unfiltered read to fail — an unreadable risk is
not a low risk.

`parent_action_id` comes from the `PARENT_OF` edge table, the sole authoritative
representation. There is no `actions.parent_action_id` column.

**Legacy-record visibility.** A Phase 1 standalone Action has no Project linkage,
so the scope predicate excludes it from every listing by construction. It remains
readable through its existing compatible path, unchanged.

### Query cost

Each listing costs a **fixed number of statements regardless of page size**:
the keyset page query, plus batched enrichment (Decisions, `PARENT_OF` parents,
and `last_activity_at`). No listing issues a query per returned row.

## Shared conventions (all authenticated routes)

### Authentication (agent API key)

`/decisions` and `/evaluate` authenticate an agent API key presented in **one of
two accepted headers**:

| Header | Status | Notes |
|---|---|---|
| `Authorization: Bearer <agent key>` | **Canonical** | Used by the `voscus_sdk` client. Scheme name is case-insensitive (`Bearer`/`bearer`); exactly one token follows. |
| `X-Voscus-API-Key: <agent key>` | Legacy, still supported | The original header; unchanged behavior for existing callers. |

Resolution rules (applied before the key is matched against the configured
agent key set), in order:

1. **If `Authorization` is absent or empty**, the server may authenticate using
   `X-Voscus-API-Key`. An empty or whitespace-only `Authorization` header is
   treated as absent, not as an invalid scheme.
2. **If `Authorization` is present and uses the `Bearer` scheme with a token**,
   that Bearer token is the presented key.
3. **If `Authorization` is present but malformed** — no token after `Bearer`, or
   any non-`Bearer` scheme — the request is rejected with
   `401 invalid_auth_scheme`. The server does **not** fall back to
   `X-Voscus-API-Key`. This holds **even when a valid `X-Voscus-API-Key` is also
   present**: a present, invalid `Authorization` header can never be bypassed by
   supplying a valid legacy key, so malformed or injected authentication data is
   never silently accepted.
4. **If both valid credential headers are present**, identical values are accepted
   (they resolve to the same presented key); different values are rejected with
   `400 conflicting_auth`. The server never silently picks one over the other.

If neither credential is supplied at all, the request is rejected with
`401 missing_api_key`.

The presented key is then compared against every configured agent key using a
constant-time comparison; no match yields `403 invalid_api_key`. The key value
is never logged, echoed in an error message, or otherwise disclosed.

### Pagination

Two modes. `limit`/`offset` is the original contract, **frozen and deprecated**;
`pagination=cursor` selects keyset pagination. Both walk the **same order**, so
switching modes never reorders results.

Which mode a request selects is explicit, because neither obvious signal works:
`offset` defaults to `0`, so its absence cannot mean "cursor", and the *first*
cursor page carries no token either.

| Request | Mode |
|---|---|
| `pagination=cursor` | cursor; without a `cursor` token this is the first page |
| a `cursor` token | cursor, implicitly |
| neither | legacy offset, unchanged |
| `offset` alongside either of the above | `400 conflicting_pagination` |

**Cursor tokens** are `v1.<payload>.<signature>`: opaque, versioned, size-capped
(512 bytes) and HMAC-signed. A token is bound to the query kind, the scope it was
issued for, and a fingerprint of the *normalized* filters — replaying one against
a different query is `400 invalid_cursor`, not a page resumed at a meaningless
position. `limit` is deliberately **not** bound, so page size may change
mid-traversal.

A cursor **carries no authorization**. Ownership predicates are re-applied from
the authenticated principal on every page; the binding is about coherence, not
access. It is signed because a cursor may carry a pinned evaluation instant that
changes what a response reports (see `docs/approvals.md`).

`VOSCUS_CURSOR_SIGNING_KEY` (≥32 bytes, stable across restarts and workers) is
required **for cursor-mode requests only**; unset, they return
`503 cursor_signing_unavailable` and legacy offset requests are unaffected.
`GET /approvals` is the exception — it is cursor-only, so the key is required
there outright.

**Ordering** is `(normalized timestamp, canonical id)`, both in the same
direction. Timestamps are normalized to a real UTC instant before comparison,
because stored values come in two shapes and text order puts a space-separated
14:00 *before* an ISO 13:00. Resolution is **milliseconds**: millisecond
chronological ordering is preserved, sub-millisecond ordering is not promised,
and the canonical id breaks ties.

**A traversal is not a snapshot.** Ordering is stable across pages because sort
keys are immutable, but filter membership is evaluated live per request — that
includes lifecycle `state` and completion-range filters, since `completed_at` and
`ended_at` move once from null to a terminal value. A row may therefore enter or
leave a filtered set mid-traversal. `GET /approvals` is the one endpoint that
pins an instant, and only for the pending/expired boundary.

The Project child counts are also **not snapshot-consistent with the page**.
The Project rows, keys, and counts are separate read-only statements, so a
concurrent committed child write may be reflected in the count even when it
occurred after the page statement. The counts remain reconstructible from the
authoritative child tables.

### Filters

Filters combine with **AND**. Unknown filters are refused (`400`) rather than
ignored — a silently dropped filter returns more rows than the caller asked for.
Malformed enums, timestamps and ranges are refused, `from` must not be after
`to`, and page size is capped.

`last_activity_at` is **returned but never orderable or filterable**. It is
derived from child rows, so it is mutable, and keyset pagination over a mutable
sort key serves rows twice or skips them; it is also unstored, so there is no
column to predicate on. `activity_from` / `activity_to` return
`400 unsupported_filter` — named explicitly so it reads as a capability gap
rather than a typo, and so it can never become an accepted-then-ignored
parameter. Date ranges over `created` / `started` / `completed` are fully
supported.

For `GET /projects`, `status`, `created_from`, and `created_to` require cursor
mode. Supplying any of them in deprecated offset mode returns
`400 invalid_request` with
`"status, created_from and created_to require pagination=cursor"`. Other
unknown parameters retain the frozen legacy offset behavior; cursor mode
refuses unknown parameters.

### `GET /projects` error precedence

Authentication happens before query or cursor parsing and before database
access. A cursor is never authority; credentials are checked again on every
page. When several failures are present, `GET /projects` resolves them in this
order:

| Precedence | Status and code |
|---|---|
| Invalid `X-Request-ID` | `400 invalid_request_id` with a fresh request id |
| Operator-key configuration/authentication | `503 admin_key_not_configured`, then `401 missing_admin_key` or `403 invalid_admin_key` |
| Database service absent | `503 db_not_configured` |
| Offset mode | filter refusal (`400 invalid_request`), then `400 invalid_pagination` |
| Cursor query parsing | `400 invalid_pagination`, `400 invalid_cursor` for an oversized token, `400 unsupported_filter`, or other `400 invalid_request` |
| Conflicting controls | `400 conflicting_pagination` |
| Signing configuration | `503 cursor_signing_unavailable` |
| Cursor verification | `400 invalid_cursor` |
| SQLite failure | `503 project_persistence_unavailable` |
| Unexpected/stored-data fault | `500 internal_error` |

The resolved request id is returned on success and every error, including the
catch-all `500`. Read requests do not consume or alter write idempotency keys.
The cursor-mode page-size code is `invalid_pagination`; oversized tokens are
`invalid_cursor`; deliberately refused filters are `unsupported_filter`.
These are announced corrections for the projects blueprint. Existing unrelated
codes are not renamed. The equivalent `unsupported_filter`/stored-data mapping
drift in lifecycle routes remains a follow-up and is intentionally unchanged.

### Error shape

```json
{
  "error": { "code": "stable_snake_case_code", "message": "Human-readable message" },
  "request_id": "..."
}
```

`code` is a stable identifier safe to branch on programmatically. `message` is
for humans and is never a raw Python exception string.

### `/decisions` behavior note (this task)

As part of adding `/evaluate`, `/decisions` now uses the same engine-error
exception classification and separates action construction from evaluation
into distinct exception-handling scopes. This is an intentional, externally
visible behavior change: a `BlastRadiusError` raised while *constructing* the
`Action` remains `400 invalid_action` (a caller-controlled validation
failure); the same exception type raised *during evaluation* (a runtime
engine failure) is now classified as the sanitized `500 engine_error`, like
every other engine-domain exception. No prior test pinned the old mapping.

### `/decisions` and `/evaluate` share one strict top-level allowlist

Both authenticated evaluation endpoints accept **exactly** the top-level fields
`action` and `request_id`. Any other top-level body field is rejected with
`400 invalid_request` and a generic message that never echoes the field name.
The check is a single shared validator (`reject_unknown_top_level_fields` in
`voscus.routes.support`, backed by `ALLOWED_TOP_LEVEL_REQUEST_FIELDS`), so the
two endpoints cannot drift apart. Provenance is never caller-controlled: a body
`facts_source` or `observation` is not read — it is now rejected outright, and
`/decisions` always evaluates with `facts_source="unverified_input"`, recording
that same value in the audit log.

---

## Not implemented in this repository

- **No OpenAPI / JSON Schema for API responses.** `schemas/action.schema.json`
  documents the canonical `Action` **input** shape only; this document is the
  source of truth for the response contract.
- **No remote connector client.** Connectors (e.g. GitHub) run in-process within
  the app; there is no separate remote connector service that calls the API over
  HTTP. Inbound GitHub deliveries enter via `POST /webhooks/github` (Voscus
  receiving a signed webhook), which is not the same as a connector calling out.
- **No caller-selectable policy.** The policy snapshot is always the server's
  active `PolicyProvider` state; there is no way to select or override it per
  request.
