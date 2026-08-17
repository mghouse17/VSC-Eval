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
`Accept` + pinned `X-GitHub-Api-Version: 2026-03-10` headers in one place.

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
4. **Respect the decision** — ALLOW/WARN forward automatically; ESCALATE either
   waits through the direct in-process API or returns a persisted approval link
   immediately through the production HTTP API, forwarding only if approved;
   **BLOCK returns a typed result** (`forwarded=False`, no execution, **no
   capability**). An escalation that is rejected/expired/cancelled/timed-out
   **raises** (`ExecutionRejectedError` / …).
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
Creating a pull request first lists open pull requests for the exact head/base pair;
an existing match is structurally rejected, and an unavailable or malformed listing
is rejected as unavailable rather than treated as an empty result.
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
  content, missing expected-SHA for overwrite, duplicate open pull request, duplicate
  release) fail closed in preflight.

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

## Ambiguous-outcome recovery

The gateway never retries a mutation whose dispatch outcome is uncertain. It stores
safe desired-state evidence and moves both execution records to `unknown`. A
server-owned, repository-allowlisted verifier may then perform only fixed GETs.

Pull-request creation records that the exact head/base pair was empty before
dispatch. Recovery lists that pair again and accepts success only when exactly one
open pull request matches the bound head, base, draft flag, and title/body digests.
Multiple or mismatched candidates remain unknown. If the create response was
received, its pull number is stored as `pull:<number>` and verification reads that
exact pull request.

With API version `2026-03-10`, a successful workflow dispatch returns a provider
`workflow_run_id`. The gateway stores it as `workflow-run:<id>` before attempting
terminal persistence; recovery reads that exact run and verifies its workflow,
ref, and `workflow_dispatch` event. This establishes that dispatch occurred, not
that workflow jobs ultimately succeeded.

Phase 1 also closes the lost-response window with a required workflow contract.
Every allowlisted dispatch workflow must declare the required string input
`voscus_correlation_id` and the exact top-level value
`run-name: "voscus:${{ inputs.voscus_correlation_id }}"`. Before authorization,
the gateway reads the workflow file at the requested ref and rejects a missing or
malformed contract. The input is reserved: callers cannot supply it. Immediately
before dispatch, the gateway generates an opaque `vc_...` value, durably stores it
as `workflow-correlation:<value>`, and injects that same value into the request.
If the response or run ID is lost, the read-only recovery verifier lists runs for
the exact workflow/ref and accepts success only when exactly one
`workflow_dispatch` run has the exact `voscus:<value>` display title and matching
workflow identity. Zero or multiple matches remain UNKNOWN, and recovery never
redispatches. A legacy 204/missing-ID response is therefore quarantined and uses
the same correlation recovery path rather than being reported as success.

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

## Trusted pull-request content observation

Before evaluating a pull-request merge, the gateway performs read-only trusted
evidence gathering through its credential-owning `GitHubClient`. It reads the open
same-repository PR, records its exact head commit SHA, retrieves every changed-file
page up to the configured trusted-observer file bound, and fetches added, modified,
and renamed file content with `ref=<observed-head-sha>`. Removed files are counted
but have no head content to scan.

The ephemeral bytes are passed to the existing `TrustedObserverService`. One
`TrustedObserverFindings` aggregate projects `secret_detected`, sensitive-path and
scan-completeness facts into both `payload.observed` and `ConnectorObservation` with
`facts_source=connector_observed`. Raw content and matched credential values are
never placed in actions, decisions, approvals, capabilities, execution records,
audit metadata, results, logs, or errors. Only bounded paths, counts, credential
category identifiers, completeness state, and SHA-256 digests survive observation.

`policies/github.yaml` hard-blocks trusted credential detection and any incomplete
content scan. API/malformed-state failures are structural preflight rejections.
Binary data, unsupported encodings, and observer file/byte/line/match/time bounds
produce `scan_truncated=true`, which is also a policy `BLOCK`; incomplete evidence
is never interpreted as clean.

The aggregate digest and observed head/base identity are part of
`expected_remote`, hence the existing assessment fingerprint and single-use
capability. Immediately before forwarding—even after an operator approval—the
executor repeats the complete observation. A move from head SHA A to SHA B changes
the fingerprint and raises `preflight_stale`; authorization for A is consumed and
cannot authorize B. The merge endpoint is never called until this revalidation and
all authorization checks succeed.

Phase 1 PR observation detects the credential patterns supported by the trusted
observer and selected structural GitHub risks. It is not general vulnerability
analysis: it does not detect SQL injection, command injection, vulnerable
dependencies/CVEs, semantic defects, or arbitrary software vulnerabilities.

## Production HTTP and SDK surface

The application factory constructs `GitHubCredential`, `HttpxTransport`, and
`GitHubGateway` only when a non-empty server token and repository allowlist are both
configured. It registers authenticated `POST /github/operations` in all cases so
partial configuration fails closed with `503 github_gateway_unavailable`.

The route accepts the same seven operation shapes as the in-process models, requires
`Idempotency-Key`, binds the authenticated agent identity and optional
`X-Voscus-Project-ID` server-side, and always uses non-blocking approval behavior.
`409 approval_pending` includes the persisted linkage ids. Retrying the same request
and key before resolution returns the same approval; retrying after authenticated
approval resumes; terminal replay returns the stored result. Tests exercise this
with the real gateway and prove exactly one fake-transport mutation.

The standalone SDK exposes `client.github.execute(typed_request, ...)`. Its typed
models contain no credential, method, URL, or header fields. The SDK may select an
operation key and project scope, but authorization and repository admission remain
server-owned.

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

## Real public-repository demo

`examples/github_gateway_real_demo.py` is a separate, opt-in real-network demo.
The fake demo and regular tests remain deterministic and never require GitHub
credentials. The real demo currently supports **public repositories only** because
the gateway cannot inspect private repositories.

### Authentication and configuration

Use an authenticated `gh` session with permission to create/administer the
disposable repository. The gateway credential is read only from
`VOSCUS_GITHUB_TOKEN`; never pass it on a command line or store it in a file. A
fine-grained gateway token needs repository-scoped **Contents** and **Pull
requests** read/write access. The `gh` identity needs repository administration
access to configure branch protection.

Set:

```
VOSCUS_DEMO_GITHUB_OWNER=<owner>
VOSCUS_DEMO_GITHUB_REPOSITORY=voscus-github-gateway-demo
VOSCUS_GITHUB_TOKEN=<gateway-only token>
VOSCUS_GITHUB_ALLOWED_REPOSITORIES=<owner>/voscus-github-gateway-demo
VOSCUS_GITHUB_PROTECTED_BRANCHES=main
```

`VOSCUS_DEMO_GITHUB_FEATURE_BRANCH` optionally replaces the default
`codex/demo-change`. The repository name is intentionally fixed so the script
cannot be pointed at an existing project.

If `gh auth status` fails or the gateway token/configuration is absent, the script
stops before inspecting or changing a repository. Repository creation prints:

```
Owner: <owner>
Repository: voscus-github-gateway-demo
Visibility: public
Purpose: disposable Voscus GitHub Gateway demonstration
```

Creation proceeds only after the operator types `CREATE PUBLIC DEMO`. There is no
environment override for this confirmation.

### Disposable identity and recovery

The public repository has an exact disposable description and
`voscus-github-gateway-demo` topic. Its only permitted files are the known README
and harmless `demo-change.txt`; neither contains Voscus source, credentials,
internal documentation, or private project data. `main` protection is enforced for
administrators, requires pull requests with zero GitHub reviewers, and disables
force pushes and deletion.

Before each setup mutation, the script re-reads repository identity, visibility,
topics, trees/content, branches, matching PRs, merge state, and protection. Missing
matching resources are added one at a time. Matching partial state is reused.
Unexpected or ambiguous state aborts without mutation. A matching merged PR is
reported as already complete and never causes an automatic replacement PR.

The ignored database
`data/github_gateway_real_demo_<owner>.db` preserves decisions, approvals,
executions, audit events, and deterministic idempotency keys across crashes. If
that database is lost, remote discovery still prevents a duplicate PR or merge;
the script reports that local audit proof is unavailable and does not claim a
fully verified success.

### Operator modes and running

Interactive mode performs the rejected and approved merge scenarios in sequence:

```
python examples/github_gateway_real_demo.py
```

The prompt belongs only to this CLI. It calls
`DatabaseService.resolve_approval(...)`, after which the existing gateway waiter
resumes. No demo interaction exists in production gateway or approval code.

For repeatable two-step operation:

```
VOSCUS_DEMO_OPERATOR_ACTION=reject python examples/github_gateway_real_demo.py
VOSCUS_DEMO_OPERATOR_ACTION=approve python examples/github_gateway_real_demo.py
```

The `reject` run records the unforwarded escalation and exits. The `approve` run
requires the same database and persisted prior rejection evidence. Values other
than `approve` or `reject` fail closed. Use `--setup-only` to converge and verify
the disposable repository without running governed actions; repository creation
still requires the exact confirmation.

The output includes only safe request/action/decision/approval/execution IDs,
status codes, GitHub request IDs, the PR number, and a canonical GitHub PR URL. It
proves zero merge-endpoint calls for rejection, one for approval, idempotent
replays, same-key/different-request conflict, audit-chain validity, token absence
from console/database/audit data, and exactly one transport close.

`gh` is used only for initial administration and read verification. Governed PR
creation and merging always use `GitHubGateway`. Credential isolation is
guaranteed by the gateway; preventing arbitrary host-level network access requires
deployment egress controls.

## Real PR credential-block demo

`examples/github_pr_security_real_demo.py` is a separate fail-closed proof against
an operator-prepared public PR. It does not create or modify setup state. Prepare:

- a public repository named exactly `voscus-github-pr-security-demo`;
- description `Disposable public repository for the Voscus PR credential-block demo.`;
- exactly the `voscus-github-pr-security-demo` topic;
- an open same-repository PR to `main` changing only `examples/demo-config.txt`;
- the documented nonfunctional AWS example access key in that file.

Set the gateway token/allowlist/protected branches as usual, plus:

```powershell
$env:VOSCUS_SECURITY_DEMO_GITHUB_OWNER = "<owner>"
$env:VOSCUS_SECURITY_DEMO_GITHUB_REPOSITORY = "voscus-github-pr-security-demo"
$env:VOSCUS_SECURITY_DEMO_GITHUB_PULL_NUMBER = "<number>"
$env:VOSCUS_GITHUB_ALLOWED_REPOSITORIES = "<owner>/voscus-github-pr-security-demo"
$env:VOSCUS_GITHUB_PROTECTED_BRANCHES = "main"
python examples/github_pr_security_real_demo.py
```

The script verifies the exact public disposable identity and then requires the
operator to type `INSPECT AND BLOCK <owner>/<repo>#<number>`. It first performs a
read-only policy preview so a missing/broken BLOCK rule can never turn the demo into
an accidental merge. It then invokes the real gateway, requires `BLOCK` and
`forwarded=false`, independently re-reads the PR as open/unmerged, verifies the
audit chain, and scans all application tables for both the gateway token and planted
example value. Output contains only the short head SHA, safe credential category,
provenance, rule ID, decision, forwarding state, final PR state, and integrity
results. It never prints the credential value or deletes/merges repository state.

### Cleanup

The demo never deletes the repository, branches, PRs, or local audit database.
Deletion of the public repository must be performed separately and only after a
new, explicit operator confirmation.

## Limitations

- In-process; only the seven typed operations above (no arbitrary API/GraphQL/webhooks
  /issues/admin).
- The fake-transport demo/tests never hit GitHub; production requires a real token +
  the shared `HttpxTransport`.
- Credential isolation is guaranteed; **direct-network blocking requires
  deployment-level egress controls**.
