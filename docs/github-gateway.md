# GitHub Gateway

`voscus.github_gateway` is the **exclusive credential + API boundary** for governed
GitHub operations. Agents hold **no** GitHub token; they submit **typed** requests to
the gateway, which owns the token, independently normalizes and observes each
request, evaluates it through the **existing** decision engine, forwards it only when
authorized, and returns the **real** upstream result. It introduces no second policy
engine, approval system, execution lifecycle, or audit pipeline, and is built on the
shared [`voscus.transport`](transport.md) abstraction (it never imports `httpx`).

This is a **Phase 1 extension** — a remote GitHub credential boundary on the existing
Phase 1 platform, not a later phase.

## Security boundary (honest)

```
Agent (no GitHub credential)
   → GitHub Gateway (owns token; normalizes; observes; decides; waits; forwards only when authorized)
   → GitHub API
```

**Credential isolation is guaranteed by construction:** the token lives only in the
gateway's `GitHubCredential` (redacted `repr`; only `authorization_header()` ever
materializes it), and the typed request models have no `method`/`url`/`headers`/
`body` field, so an agent cannot supply an `Authorization` header, an arbitrary URL,
or a raw request. The token never appears in config serialization, logs, audit
metadata, results, or exceptions.

**Full direct-network blocking is a deployment concern.** The gateway cannot, by
itself, stop an unrestricted host process from making its own outbound call — that
requires **deployment-level egress controls** (agent container denied
`api.github.com`, gateway container allowed). The gateway guarantees credential
isolation; network isolation must be configured at deployment.

## Core invariant

**No GitHub _mutation_ occurs before authorization.** The gateway does make
read-only, **authorized inspection** calls (GETs, using the token) to observe trusted
state *before* the decision — these are reads, never mutations. Every mutating
operation follows: normalize → observe → **persist decision** → resolve approval (if
required) → **authorize execution** → forward. Never agent→GitHub directly; never
forward-a-mutation-then-evaluate.

## Supported operations

Typed, immutable requests (no raw HTTP): `CreatePullRequest`, `UpdatePullRequest`,
`MergePullRequest`, `DeleteBranch`, `UpdateRepositoryContent`, `TriggerWorkflow`,
`CreateRelease`. Each maps to exactly one fixed GitHub method+path the client
constructs; the agent controls only validated typed fields. `GitHubClient` owns the
`Accept` + pinned `X-GitHub-Api-Version` headers in one place.

## Governed run sequence

`GitHubGateway.execute(request, *, actor, idempotency_key) -> GitHubGatewayResult`:

1. **Idempotency claim (atomic authority)** — atomically INSERT a row into the
   `github_gateway_requests` ledger keyed by `idempotency_key` (the DB uniqueness
   constraint is the race-free authority). A conflict replays the stored result,
   reports in-progress status, or (different fingerprint) raises
   `IdempotencyConflictError`; an approved escalation is replayed **by reference**,
   so a retry never mints a second approval or a duplicate mutation.
2. **Preflight** — structural gates (repository allowlist + canonicalization,
   ref/path/workflow validation, merge-method/content-size limits, expected-SHA for
   overwrite, duplicate-release) then the **trusted observation** (authorized GETs).
3. **Decide + persist** — build the canonical `Action` (`target_system="github"`,
   `payload.requested` vs `payload.observed`), `evaluate_action` against
   `policies/github.yaml`, and `persist_evaluation`.
4. **Respect the decision** — ALLOW/WARN forward automatically; ESCALATE waits for a
   human approval (`ApprovalWaiter`), forwarding only if approved; **BLOCK returns a
   typed result** (`forwarded=False`, no execution, **no capability**). An escalation
   that is rejected/expired/cancelled/timed-out **raises** (`ExecutionRejectedError`
   / …).
5. **Report + forward** — `ExecutionService` create → authorize → start; the executor
   **re-observes** the security-critical state (revalidating both fingerprints + the
   caller lease — stale ⇒ reject **before** any mutation), forwards one fixed GitHub
   call, maps a non-2xx to a typed error, and returns the operation-specific
   normalized result; then complete/fail is reported and the result stored.

## Independent observation + risk

Before deciding, the gateway independently reads GitHub state (PR state/head/base/
mergeability/author; branch SHA/protection/default; content blob SHA/size/sensitivity;
workflow identity; release/tag presence) and derives `payload.observed` signals.
Unverifiable security-relevant state sets `status_unknown` ⇒ ESCALATE (fail closed).
The **expected remote state** (observed head/branch/blob SHA, tag presence) is bound
into the capability; the executor re-reads it immediately before mutating and rejects
any drift or a broken caller lease (`expected_head_sha`/`expected_sha`) as
`PreflightStaleError`. The single-use capability is **consumed on every path after
claim** — stale revalidation, GitHub/transport error, or success.

## Policy (`policies/github.yaml`, `target_system: "github"`)

- **BLOCK** — deleting a default or protected branch (a policy `hard_block`, returned
  as a blocked result).
- **ESCALATE** — merge into a protected base; PR base change; content on a protected/
  sensitive/config path; deployment/production workflow; public release; ordinary
  branch deletion; unverifiable state.
- **WARN** — ordinary PR create/update/merge, feature-branch content, non-deployment
  workflow dispatch, draft/prerelease.
- Structural rejections (malformed/non-allowlisted repo or workflow, oversized
  content, missing expected-SHA for overwrite, duplicate release) fail closed in
  preflight.

## Result (real status + normalized) — R5

`GitHubGatewayResult` carries the **real upstream status code + GitHub request-id**
and an **operation-specific normalized result** (`PullRequestResult`, `MergeResult`,
`BranchDeletionResult`, `ContentUpdateResult`, `WorkflowDispatchResult`,
`ReleaseResult`) — not the raw response. It links `request/action/decision/approval/
execution/capability` ids, with those nullable for a non-forwarded (BLOCK) outcome
(`forwarded`, `not_forwarded_reason`). It never carries the token, headers, cookies,
transport internals, stack traces, or credential-bearing URLs.

## What is never persisted (R2)

Raw `UpdateRepositoryContent.content` and `TriggerWorkflow.inputs` **values** stay
ephemeral on the in-memory request handed to the executor. Only `content_sha256` /
size / type / path / sensitivity and workflow **input names** + redacted value
digests reach the payload, decision, audit, `observed_effects`, and capability — so
source code, configuration, or deployment secrets never land in the database or hash
chain.

## Response/error mapping (D13)

401/403 → `GitHubAuthorizationError`, 404 → `GitHubResourceNotFoundError`, 409 →
`GitHubConflictError`, 422 → `GitHubValidationError`, 429 → `GitHubRateLimitedError`,
5xx → `GitHubUpstreamError`, transport timeout → `GitHubTimeoutError`. Each preserves
the status code, the safe GitHub `message`, and the GitHub request-id.
`GitHubRateLimitedError` carries `retry_after_seconds`; the gateway does not
auto-retry a mutation — the caller re-submits with the **same** idempotency key, so a
later retry is deduped.

## Audit (migration 013)

Eight event types (`github_gateway_preflight_rejected`, `…_evaluated`, `…_blocked`,
`…_authorization_required`, `…_execution_started`, `…_forwarded`, `…_succeeded`,
`…_failed`) join the shared hash-chained log via the established additive widening.
Metadata carries the id set + operation/repository/resource + GitHub status/request-id
+ safe summary — never the token, headers, raw content, or secret inputs.

## Configuration

`VOSCUS_GITHUB_TOKEN` (gateway-only; fails closed if absent),
`VOSCUS_GITHUB_ALLOWED_REPOSITORIES` (required allowlist), `VOSCUS_GITHUB_API_BASE`
(HTTPS required except localhost), `VOSCUS_GITHUB_POLICY_PATH`,
`VOSCUS_GITHUB_PROTECTED_BRANCHES`, `VOSCUS_GITHUB_PROTECTED_TAGS`,
`VOSCUS_GITHUB_ALLOWED_WORKFLOWS`, `VOSCUS_GITHUB_TIMEOUT_SECONDS`,
`VOSCUS_GITHUB_MAX_RESPONSE_BYTES`, `VOSCUS_GITHUB_MAX_CONTENT_BYTES`, and capability
TTLs.

## Demo

```
python examples/github_gateway_demo.py
```

Over an injected fake transport (no network): create PR (WARN → forwarded), update PR
(forwarded), merge into protected `main` (ESCALATE → operator **rejects** → merge
endpoint never called), approved merge (head SHA revalidated → forwarded), delete
feature branch (ESCALATE → approved → deleted + verified), production workflow
(ESCALATE → rejected → no dispatch), public release (ESCALATE → approved → real
release object). Prints the id set, decision, execution status, GitHub status +
request-id, safe result, and confirms the audit chain is valid.

## Limitations

- In-process; only the seven typed operations above (no arbitrary API/GraphQL/webhooks
  /issues/admin).
- The fake-transport demo/tests never hit GitHub; production requires a real token +
  the shared `HttpxTransport`.
- Credential isolation is guaranteed; **direct-network blocking requires
  deployment-level egress controls**.
