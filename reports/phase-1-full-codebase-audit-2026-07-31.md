# Phase 1 Full Codebase Audit

**Audit date:** 2026-07-31  
**Scope:** `VoscusPhase0` execution control, agent supervision, approvals,
guarded filesystem/shell/Git operations, GitHub gateway, observer, policy,
audit, persistence, SDK, failure handling, and release exit criteria.  
**Method:** Static trace, targeted adversarial probes, demos, focused suites,
full test suite, coverage, lint, and deployment-composition review.  
**Original change policy:** The 2026-07-31 audit was audit-only. This document
was reassessed on 2026-08-01 after remediation work; the original evidence is
preserved below for traceability.
**Remediation reassessment:** 2026-08-02
**Code snapshot:** commit `242b261` plus the current uncommitted remediation worktree
changes. Items marked "working tree" are implemented and tested but not yet
committed.

## 2026-08-05 GitHub crash-window matrix

Checklist item 3.5 required "the complete production crash-window matrix" for
the GitHub gateway. It now exists: `tests/test_github_crash_window_matrix.py`
holds **28 cells — seven gateway mutations × four crash windows — all green**,
plus 52 contract regressions in `tests/test_github_crash_window_contract.py`
(29 guarding the matrix, 23 covering scoped reconciliation).
The `phase1-release-evidence` manifest gains a fail-closed 28-cell section and a
contract hash covering the matrix module, its harness, and its child-process
server.

Two findings came out of building it, and both matter more than the tests:

**1. Automatic GitHub reconciliation was unreachable for scoped work.** The
candidate query compared a project scope string with a lifecycle project UUID,
so it could only ever select operations that carried neither a project header
nor a session/run. This is why the 28 cells run on the default scope — running
them scoped would have silently proven nothing about the automatic path.
Remediated on 2026-08-05, the day after it was found: selection is now a
compatible-namespace invariant joined through the `api_project_scopes` bridge,
with no schema change, and it is strictly stronger than what it replaced.
Chasing it surfaced the same defect on the operator path
(`routes/recovery.py::_candidate`), where scoped unified work was listable but
neither inspectable nor resolvable; that is fixed in the same pass. Both are
recorded above with their two deliberate, tested fail-closed narrowings. The 28
cells stay unscoped so the default configuration keeps its own crash-window
evidence; the scoped path has its own end-to-end coverage.

**2. An in-process exception cannot demonstrate a crash window.** Every
exception that escapes `GitHubGateway.execute`, including `ApprovalPendingError`
on the approval-pending path, is caught at `github_gateway/service.py:298`,
which calls `idempotency.release(...)` and hands ownership back cleanly. Two
successive designs for this matrix were rejected for claiming crash and fencing
evidence from that path. The window is now induced by an actual `os._exit(137)`
inside a preflight GET of the request that owns the ledger claim, and every such
cell asserts the dead owner's lease was **not** released — so a regression to
handled-cleanup semantics fails loudly instead of passing quietly.

What this is and is not: the evidence is **locally production-shaped** — real
Flask application, real loopback sockets, real SDK clients, a file-backed
provider stand-in whose state survives a process death, and real database and
transport boundaries for every fault. It is **not externally demonstrated**.
No green Actions artifact exists for the expanded contract, branch protection
has not been configured to require it, and nothing here ran against a real
disposable GitHub repository. **The Gate 5 external release gate remains NOT
MET.**

## 2026-08-01 remediation reassessment

The 2026-08-02 workflow-dispatch correlation remediation is covered by the
broader GitHub gateway/recovery group: **145 passed in 22.88s**. Touched-source
lint remains **10.00/10**, and `git diff --check` reports no whitespace errors.

### Continuation verification (2026-08-01)

The subsequent working-tree remediation batch was verified with one isolated,
non-concurrent pytest process: **252 passed in 70.94s**. Pylint remains
**10.00/10**. Verified changes in this batch are:

- `/decisions` decision persistence and terminal ledger finalization are one
  transaction; injected terminal-ledger failure rolls back both and releases
  the key for retry while returning 503.
- `AgentRuntime` persists ambiguous post-dispatch reporting outcomes as
  `unknown` in a separate recovery transaction without redispatch.
- atomic migration 020 owns reconciler heartbeat state; constructor and health
  checks do no schema writes before the schema gate.
- all connectors use one complete canonical policy digest and revalidate it
  immediately before dispatch.
- observer `max_files` is enforced with fail-closed incomplete-scan evidence.
- per-operator credentials record the authenticated operator identity; the
  legacy shared admin credential is explicitly stored as shared provenance.
- `POST /executions/{execution_id}/retry` is live, authenticated,
  ownership-checked, and requires an idempotency key.
- migrations 021/022 add GitHub gateway leases, fencing, durable `unknown`,
  provider correlation, and content-safe desired-state evidence. Expired
  pre-dispatch work has exactly one replacement owner; stale owners and
  post-dispatch work cannot redispatch. The former strict capability-recovery
  xfail is now a normal passing regression.
- GitHub success reporting and ledger finalization now share an owned
  transaction. A transport timeout or injected terminal-persistence failure
  leaves both the execution and gateway ledger durably `unknown`.
- `AgentRuntime` and every filesystem, shell, and Git facade boundary require a
  caller operation key. Mutations claim the scoped operation ledger before
  stateful preflight, replay terminal safe envelopes, reject fingerprint
  conflicts, fence expired pre-dispatch owners, and never redispatch an
  `unknown` outcome. The canonical ledger links action, decision, approval, and
  execution; audit stores only the key digest, and raw file/shell content is
  excluded.
- `/recovery/operations` now provides dual-authenticated, principal/project-
  scoped list, inspect, conservative reconcile, and bounded-evidence resolution
  for unified-ledger UNKNOWN/stuck work. Reads and mutations are audited under
  the named operator; the shared legacy credential is refused. Agent execution
  routes can no longer self-reconcile caller-asserted outcomes. Migration 023
  widens the audit vocabulary without rewriting hash history.
- `voscus approvals` now calls the authenticated Approval Lifecycle API. It no
  longer accepts `--db` or `--reviewed-by`, never opens SQLite, and sources the
  operator credential from `VOSCUS_OPERATOR_KEY` rather than command arguments.
- migration 024 scopes GitHub gateway idempotency by principal, project, and
  caller key, derives a collision-safe execution key, and isolates unlinked
  history. GitHub UNKNOWN/stuck rows now participate in the dual-authenticated
  recovery API through opaque references with atomic execution/ledger resolution.
- terminal recovery resolution now fails closed unless a server-owned evidence
  verifier attests the bounded descriptor. A named operator's assertion is no
  longer treated as proof; missing or rejected verification preserves UNKNOWN.
- the production composition now builds `github-read-verifier-v1` when the
  server owns a GitHub credential and repository allowlist. Fixed GET resolvers
  cover PR update/merge, branch deletion, content update, and release creation;
  create-PR now uses a verified-empty head/base preflight plus an exact unique
  desired-state match. Workflow dispatch verifies a required correlation contract
  in the remote YAML, persists and injects a server-owned correlation before the
  mutation, stores a returned provider run ID when available, and can recover a
  lost response from exactly one matching workflow/ref/event/run title.
- atomic migration 025 adds lease owner/expiry, heartbeat, absolute deadline,
  and monotonic fencing state to general executions. AgentRuntime and GitHub
  governed dispatch now claim before start and use fenced terminal CAS. An
  expired pre-dispatch owner may be replaced; expired post-dispatch work is
  never reclaimed and is reconciled to `unknown` without redispatch.
- authenticated execution claim and heartbeat endpoints enforce action
  ownership and return only the owner/token plus server-owned timing state.
  Dispatch-capable HTTP transitions require that fenced reference, and the SDK
  now composes create/authorize/claim/start and carries the lease into terminal
  result reporting.
- file-backed AgentRuntime and GitHub gateway dispatch now run automatic renewal
  on a separately created, thread-owned SQLite connection. Execution plus outer
  operation/gateway ledger leases advance during slow connector/provider calls;
  forced fencing is detected before terminal persistence and the result is
  quarantined as `unknown`.

The GitHub gateway/recovery/migration regression set adds **70 passed in
13.37s**. The outer-idempotency/runtime/facade group is **143 passed in
123.68s**; the shared operation-ledger/reconciler group is **87 passed in
20.89s**. Full source lint remains **10.00/10** and `git diff --check` is clean.

The operator/recovery regression group is **195 passed in 20.42s**, and all CLI
suites are **91 passed in 23.35s**.

The scoped GitHub recovery/migration/audit group is **173 passed in 22.60s**.

The concrete GitHub verifier/recovery/migration/audit group is **226 passed in
24.86s**; full source lint remains **10.00/10**.

The focused general-execution lease and migration group is **9 passed in
1.85s**. The broader execution/reconciler regression group is **116 passed, 1
skipped in 20.19s**, and the runtime/GitHub/facade integration group is **64
passed in 46.61s**.

The authenticated remote-worker HTTP/SDK contract group is **97 passed in
28.73s**. The subsequent execution, reconciler, runtime, GitHub, capability,
and outer-idempotency regression group is **171 passed, 1 skipped in 87.86s**.
The complete SDK suite is **152 passed in 11.82s**. Full source lint remains
**10.00/10**.

The automatic runtime/GitHub heartbeat adversarial tests are **4 passed in
6.36s**; the related runtime, gateway, lease, and fencing regression group is
**51 passed in 17.66s**. The final heartbeat plus HTTP/live-SDK integration run
is **54 passed in 14.38s**.

The authenticated guarded filesystem/shell/Git HTTP and standalone SDK contract
group is **9 passed in 2.85s**; the touched source lint group is **10.00/10**.

The guarded Git transport/config adversarial group is **19 passed in 18.53s**.
After frozen-index/ref-CAS hardening, the complete guarded Git suite is **74 passed
in 214.90s** and the final executor/preflight/policy group is **39 passed in
145.97s**.
Effective push URLs now require server-allowlisted protocols and hosts before any
remote access; local/file/ext transports, URL rewrites, unsafe repository config,
ambient Git config injection, helpers, and post-authorization config changes fail
closed. Commits now execute from the exact approved tree through a private index,
`commit-tree`, and expected-old `update-ref`. Late staging is excluded without
being lost, concurrent ref movement cannot be overwritten, amend parents are
capability-bound immutable OIDs, repository author identity is ignored, and
attributes/hooks/external drivers are outside the execution path.

The GitHub attribution-focused recovery group is **65 passed in 5.52s**. It covers
unique create-PR recovery, duplicate refusal, exact workflow-run recovery, and the
crash after provider success but before terminal ledger persistence.
The broader GitHub gateway/recovery regression group is **144 passed in 22.27s**.

The strengthened containment configuration/negative-authority group is **17
passed, 2 Docker tests deselected in 4.93s**. After Docker Desktop became
available, the isolated Compose validation and live containment proof were run
cleanly against Docker Engine 29.6.2 and Compose 5.3.1: **2 passed, 17 deselected
in 61.56s**. Project-scoped teardown also proved that no containment containers,
volumes, or images remained. The same executions are owned by a separate mandatory
`docker-containment` CI job that first requires a working daemon and Compose. A
dependent `phase1-release-evidence` job now implements the six-case Gate 5 record.
Actions run `30764083414` produced the first green six-case artifact; a green run
of the expanded 45-cell contract and the required-check branch-protection setting
remain external evidence.

The next workflow implementation batch closed two concrete composition gaps.
The standalone SDK now has a distinct named-operator client that emits the
operator credential header (and dual agent authentication only for recovery),
approval resolution no longer sends a caller-asserted reviewer, and typed
recovery list/inspect/observe-evidence/reconcile/resolve resources are available. Guarded Git now
offers an authenticated `stage` operation for explicit regular-file paths. It
always escalates, binds exact file digests/modes plus the prior index digest,
uses Git's exclusive index lock, disables filters, rejects concurrent index
movement, and verifies the installed staged bytes. Shell `git add` remains
denied. A credential-blind resumable agent runner now composes session/run,
write/read, verification, stage, commit, push, and create-PR with stable outer
keys, while a separate operator runner resolves approval. The focused workflow,
operator SDK, staging route/facade, and guarded SDK group is **12 passed in
6.11s**. The broader guarded Git group is **79 passed in 335.36s**, the complete
SDK suite is **160 passed in 14.19s**, and touched-source lint is **10.00/10**.
The rebuilt live Docker containment proof also remains green: **2 passed, 17
deselected in 65.35s**, followed by an empty project-scoped container, volume,
and image inventory.

The duplicate-prevention continuation closes the remaining Gate 2 operation-
coverage gap with one exhaustive, enum-drift-guarded adversarial matrix. It
crosses all nine guarded local mutations — filesystem write/delete/mkdir/
rename/move, shell execute, and Git stage/commit/push — with sequential replay,
synchronized concurrent replay, conflicting key reuse, expired-owner takeover
plus stale-owner fencing, and post-dispatch terminal ambiguity. All **45 cells
passed in 64.59s** with exactly one execution and connector dispatch per cell;
UNKNOWN replay never redispatched. The retained release manifest remains a
six-case production-workflow record and now additionally requires and hashes the
exact 45-cell JUnit report.

This does **not** close the release gate. Meaningful brokered Git mutation
coverage, production containment, and the real disposable GitHub workflow are
now implemented and executed. The live run completed edit/test/stage/commit/
push/create-PR through two authenticated approval/restart boundaries, preserved
complete linkage, and replayed without another commit or PR. Production-shaped
post-PR reporting-crash recovery, pre-dispatch GitHub outage retry, database/API
outage replay, concurrent terminal replay, and synchronized in-flight duplicate
execution now also pass locally. The release-evidence job and hash-bound manifest
are implemented. The workflow pre-response attribution gap is closed for workflows
that satisfy the enforced correlation contract. Remaining work is a green Actions
artifact and required-check branch-protection record.

### Current verdict

**NO — Phase 1 is still not enforcement-ready, but the original critical code
defects and most high/medium defects are now remediated in the working tree.**

The runnable baseline is repaired, the standalone self-approval API has been
removed in the current working tree, approvals are bound to persisted governance
state and consumed once, SQLite and migrations have a substantially stronger
durability substrate, governed connector audit events carry relational
linkage, and runtime/facade mutations now have durable outer-operation replay.
Those changes materially improve the control plane.

The production application now exposes the GitHub gateway and authenticated
guarded filesystem/shell/Git executor surfaces with standalone typed SDK clients.
Workflow dispatch now fails closed unless the remote workflow implements the
server-owned correlation-input/run-name contract; a lost provider response can be
resolved from one exact read-only run match without redispatch. The release gate
remains blocked because the completed failure/duplicate matrix has not yet been
captured by the mandatory release runner. The real edit/test/commit/push/PR workload,
authenticated approval/restart sequence, terminal replay, linkage verification,
and credential-persistence scan have now passed.

Status meanings in this reassessment:

- **Remediated:** implemented in the inspected code and covered by a targeted
  regression test.
- **Partial:** useful implementation exists, but the original assurance claim is
  not yet established end to end.
- **Open:** the original finding remains materially true.

### Original release-blocker status

| Finding | Current status | Current evidence and remaining work |
|---|---|---|
| P1-01 — Standalone self-approval | **Remediated (working tree)** | Filesystem, shell, and Git facades no longer expose public `authorize(approver=...)` or caller-provided `capability=` paths. They delegate to `AgentRuntime`; escalation returns a persisted `approval_id`, and resumption consumes an authenticated approved record. Capability recovery is implemented for the runtime. Gateway recovery remains dependent on execution/gateway leases and is tracked under P1-06. |
| P1-02 — Python 3.12 identifier failure | **Remediated (committed)** | Core now has a portable RFC 9562 UUIDv7 generator. CI runs Python 3.12, triggers on both `main` and `master`, builds the image, and runs `scripts/container_smoke.py` inside it. |
| P1-03 — GitHub gateway absent from production composition | **Remediated (working tree)** | The application composes `GitHubGateway`, a server-owned credential, shared bounded transport, and GET-only recovery verifier only when token plus repository allowlist are configured. Authenticated `POST /github/operations` exposes exactly seven typed mutations, requires outer idempotency, binds actor/project server-side, and returns persisted approval linkage without blocking. The standalone SDK implements the same closed typed surface. Route, SDK, production-composition, real-gateway approval/resume tests, and a disposable public GitHub push/PR proof pass. |
| P1-04 — Decision retries not idempotent | **Remediated (working tree)** | `/decisions` requires `Idempotency-Key`, detects fingerprint conflicts, and replays terminal envelopes. Decision persistence and claimed-to-responded ledger finalization share one owned transaction; injected finalization failure rolls both back, releases the claim, and returns 503. |
| P1-05 — Runtime retries can duplicate mutation | **Remediated (working tree)** | `AgentRuntime.execute()` and all filesystem, shell, and Git facade methods require a caller operation key. Mutations claim a principal/project/connector-scoped ledger before preflight, reuse the key for execution idempotency, replay terminal safe envelopes, reject conflicting fingerprints, fence expired pre-dispatch owners, and preserve `unknown` without redispatch. GitHub separately requires and durably claims its gateway key. |
| P1-06 — Unknown outcomes/recovery | **Partial** | Runtime and GitHub ambiguity durably transition to `unknown` without redispatch. Unified and GitHub ledgers have authenticated, audited, ownership-scoped operator APIs and atomic evidence resolution; GitHub idempotency is principal/project scoped. General execution ownership is durable and fenced in governed runtime/gateway and authenticated HTTP/SDK paths, with deadline reconciliation that never reclaims dispatched work. File-backed runtime and gateway connector calls automatically renew execution plus ledger ownership. Create-PR recovery requires an empty exact-pair preflight and one exact desired-state match. Workflow dispatch requires a verified correlation contract, persists its server-owned token before mutation, and resolves a lost response only from one exact matching run. Broader per-mutation crash-window evidence remains incomplete. |
| P1-07 — Agents can bypass the control point | **Remediated (working tree; branch protection pending)** | The production Compose overlay runs an SDK-only agent with no authority mounts, Git, reusable provider/operator credentials, or provider egress. Application roles split workspace/shell, Git-only transport, and workspace-free GitHub authority. The live Docker bypass proof and complete disposable-repository workflow passed. Actions run `30764083414` produced the green dependent six-case artifact. The expanded artifact additionally binds the 45-cell mutation matrix; its green run and the required-check setting remain external evidence. |

### Additional remediation completed

| Area | Status | Verified implementation |
|---|---|---|
| Atomic schema upgrades | **Remediated (committed)** | The migration runner now splits complete SQL statements, takes a cross-process migration lock, rechecks schema version after the lock, wraps atomic/rebuild migrations transactionally, and performs rollback/upgrade checks. |
| Audit protocol and linkage schema | **Remediated (committed)** | Migration 016 promotes `execution_id` to an indexed foreign key, introduces hash protocol v2 while retaining v1 verification, and uses an event-specific linkage matrix. |
| Governed connector linkage | **Remediated (working tree)** | Post-normalization filesystem, shell, Git, and GitHub audit stages now require real `action_id` and `decision_id`; execution/escalation identifiers are included where available. Preflight rejection is the explicit no-action exception. |
| SQLite multiprocess substrate | **Remediated; retry confinement now enforced (2026-08-05)** | File-backed connections enable WAL and `busy_timeout`; web and reconciler services share one data volume. The claim that "bounded retry is confined to database-only work" was previously carried by a docstring and a shallow check that inspected one function body, matched dispatch by verb name, trusted any receiver *spelled* `conn`, and could be bypassed by passing the retried callable as a keyword argument. It is now enforced two ways. Structurally: the arbitrary-callback API is deleted, retry is reachable only through a closed named operation set taking runtime-validated inert value objects, the loop owns the transaction so a committed attempt cannot be replayed, and retry refuses to run inside a transaction it does not own. Transitively: `scripts/retry_call_graph.py` discovers retry loops by reverse graph and walks both the full operation graph and the strict attempt graph, failing closed on unknown or dynamic calls, on any function-local import reachable from a root, and on canonical `(module, qualname)` sinks. Two real defects were closed on the way: the loop imported `voscus.config` *inside* the retried function, so a cold first attempt could materialize a secret; and nesting the loop inside an owned transaction silently removed the rollback between attempts. Evidence: 31 call-graph tests (22 adversarial graphs, 15 of them rejections each for its own stated reason) and 8 runtime tests driving real lock contention. Named residual limitations: call- rather than import-reachability outside the retried region, and transaction scopes outside retry roots remaining unverified. |
| Transaction ownership | **Remediated (working tree)** | Ownership is tracked per SQLite connection rather than by one context-wide boolean, preventing a transaction on one connection from suppressing a commit on another. |
| Approval provenance supplied by request body | **Remediated (committed)** | The approval route no longer accepts caller-selected `reviewed_by`; it records the authenticated principal. Legacy approvals are superseded during migration and cannot authorize new work. |
| Approval binding and single-use consumption | **Remediated (working tree)** | Authorization verifies approval status, decision/action binding, expiry, policy version, provenance, and conditions, then consumes the approval with the execution claim. Runtime recovery can reissue a lost capability only for an authorized, never-dispatched execution. |
| Approval conditions silently ignored | **Remediated (working tree)** | The operator route rejects non-null conditions, and authorization also fails closed if conditioned legacy/database state is encountered. |
| Generic payload secret persistence | **Remediated (committed)** | `/decisions` performs bounded secret screening before action construction or persistence and audits rejection without recording payload, match, or location. |
| Reconciler health truthfulness | **Remediated (working tree)** | A sweep updates `last_success_at` only when row processing succeeds; repeated row errors make health stale/unhealthy. Automatic provider-read failures also hold health unsuccessful throughout their bounded retry window, so backoff cannot falsely turn a known outage green. |
| Lint defect | **Remediated** | `python -m pylint src/` completes with 10.00/10 and exit code 0 on the reassessed tree. |

### Remaining partial and open findings

| Area | Status | Remaining acceptance evidence |
|---|---|---|
| Operator identity | **Remediated (working tree)** | `VOSCUS_OPERATOR_KEYS` authenticates stable per-operator identities. The legacy shared key is explicitly attributed to `shared:legacy-admin` with `api_shared_credential`, not individual provenance, and cannot authorize execution. |
| Complete policy binding | **Remediated (working tree)** | One canonical digest binds ordered effects/rules, complete conditions, reasons, defaults, and evaluator configuration; every executor revalidates the active digest immediately before dispatch. |
| Capability-mint crash recovery | **Remediated (working tree)** | Runtime and GitHub recovery are restricted to authorized, never-dispatched executions. GitHub lease takeover selects exactly one fenced owner; the former strict xfail now passes normally. |
| Decision atomicity | **Remediated (working tree)** | Decision persistence and `evaluated -> responded` finalization share one transaction. Injected terminal failure rolls back both, returns 503, and releases the key rather than caching the outage. |
| Sequential/concurrent replay coverage | **Remediated (working tree)** | The exhaustive guarded-mutation matrix covers every filesystem mutation, shell execute, and Git stage/commit/push across sequential and concurrent replay, conflicting reuse, expired-owner takeover/stale fencing, and post-dispatch ambiguity. Each of 45 cells asserts one execution and one connector dispatch. Mutation-enum drift fails collection. Decision and all seven GitHub mutations retain their boundary-specific ledger suites. |
| Durable execution unknown | **Remediated (working tree)** | AgentRuntime and GitHub persist `unknown` in separate recovery transactions without redispatch; GitHub also atomically rolls back partial success reporting first. |
| General execution ownership | **Remediated (working tree)** | Migration 025, `ExecutionService`, AgentRuntime, GitHub gateway, HTTP routes, SDK, and the reconciler implement durable claim/heartbeat/deadline state and fenced start/terminal CAS. File-backed runtime/gateway calls automatically renew execution plus outer-ledger ownership. Expired `authorized` work is replaceable; expired or fenced `executing` work becomes `unknown` and is never redispatched. |
| Compose stack could not configure a named operator | **Remediated 2026-08-05** | `docker-compose.yml` interpolated `VOSCUS_ADMIN_KEY` and `VOSCUS_AGENT_KEYS` but never `VOSCUS_OPERATOR_KEYS`, so the shipped stack could only administer approvals through the shared legacy admin key — the one credential with no individual provenance. Approval commands moved behind the authenticated API (`cli.py` `_approval_api_config`), which made this visible as a container CLI failure rather than a configuration gap. `VOSCUS_OPERATOR_KEYS` is now an empty-defaulted interpolation on the `voscus` service, blanked in the containment overlay beside the other inherited secrets so an ambient shell value cannot collide with `VOSCUS_OPERATOR_KEYS_FILE`, documented in `.env.example`, and covered by `tests/test_docker_config.py` (the containerised CLI reaches the API with a named operator, and fails closed with `VOSCUS_OPERATOR_KEY is required` without one). |
| Automatic GitHub reconciliation reachability | **Remediated 2026-08-05 (found the same day)** | `GitHubAutomaticRecovery.due_candidates` compared `github_gateway_requests.project_id` (a project **scope string**) with `executions.project_id`/`actions.project_id` (a canonical **lifecycle project UUID**). The namespaces are never equal, so the scheduled sweep selected a GitHub UNKNOWN row only when the originating request carried no `X-Voscus-Project-ID` header **and** no session/run: in any project-scoped or lifecycle-linked deployment the automatic reconciler was unreachable and UNKNOWN work waited for an operator. Existing unit coverage passed because it seeds ledger rows directly with matching scopes rather than going through the gateway, so the defect only appeared over the real HTTP path. Selection is now a compatible-namespace invariant — scope compared only to scope, UUID only to UUID, joined through the `api_project_scopes` bridge (migration 026), with no schema change. It is strictly stronger than what it replaced: cross-project exclusion is enforced for the first time (both operands are finally UUIDs), the referenced session and run must exist and agree with the execution's project and the caller's principal and scope, and the action's own project, session and run must match the execution's. Proven end to end through the real Flask/SDK path by `tests/test_github_crash_window_contract.py` (positive scoped resolution plus 18 single-column negative isolation cases). **Two deliberate narrowings**, both fail-closed and both tested: rows migrated across `024_github_gateway_scope.sql`, whose scope column was backfilled from the UUID namespace, are no longer automatically eligible (no bridge row is ever keyed by a UUID) — an operator can still list, inspect and resolve them by supplying that UUID as the project scope, proven by `test_legacy_uuid_valued_scope_remains_operator_recoverable`; and pre-026 lifecycle rows, whose `owner_agent_id`/`project_scope` are NULL, fail the ownership comparison rather than matching it. |
| GitHub crash-window evidence | **Remediated locally (external record pending)** | 28 production-shaped cells — seven gateway mutations x four crash windows — are green. Real process death (`os._exit(137)`) inside a preflight GET proves a killed owner's lease is not released, that zero provider mutations occurred, and that a fenced resume after expiry yields exactly one eventual mutation. A SQLite trigger rejecting only the final `status='succeeded'` ledger write proves `complete_execution` and both success audits roll back atomically. Lost-response and lost-caller-response windows prove no redispatch and durable terminal replay. The two attribution gaps are closed (see the row below), which changed what ten of the cells assert: automatic recovery now resolves only operation-correlated evidence, so five of the seven operations end their two recovery windows still UNKNOWN with the reason recorded. That is a reduction in what the suite demonstrates about automatic resolution and an increase in what it demonstrates about refusal; both are stated rather than netted off. `TEST_CONTRACT_VERSION` is bumped so an older manifest cannot be read as evidence for this contract. No green Actions artifact and no disposable-repository run exist for it. |
| GitHub recovery evidence | **Remediated 2026-08-06 — attribution, not agreement** | Recovery evidence now records how strongly it ties observed state to the operation, and automatic resolution requires the strongest class. **The defect:** `_update_content` compared only path, branch and a content digest, and `_update_pull_request` only the requested final field values — so a byte-identical file or an already-satisfied field attested this operation's success. **The rule:** a final-state match is not attribution. `operation_correlated` means a server-owned unguessable token minted before dispatch is present in the observed object; `preflight_transition` means the pre-state was observed and the post-state differs as intended, which proves a change across this operation's window but never who caused it; `final_state_only` and `effect_absent` are weaker still. Only `operation_correlated` resolves automatically. `update_repository_content` earns it through a `Voscus-Operation-Id` commit trailer and a seven-part single-commit proof in 3-4 bounded GETs. **Search and proof are separate reads.** GitHub's list-commits response carries no `files`, so the listing may only locate a candidate by its trailer; that candidate is hydrated through `GET /commits/{sha}`, the detail's `sha` must equal the candidate's, and every structural check runs against the detail. On the direct `content-commit:<sha>` path a mismatched detail ends the attempt rather than falling back to searching. The changed-path proof is an exact-one-file invariant — the Contents API writes a single path, so `files` must hold exactly one entry naming the requested path — which also sidesteps truncation, since GitHub caps `files` at 300 and a one-file commit is never truncated. `trigger_workflow` already had it. `update_pull_request` cannot: `PATCH /pulls/{n}` has no carrier for a server-owned token except the caller's own title and body, a body edit emits no timeline event at all, and the events that do exist carry the credential's actor. It is head-bound and honestly labelled instead. Create-PR, merge and delete-branch prove transitions; create-release proves only final state, because its preflight refuses a *known* duplicate tag but lets an unverifiable read through, so absence is never proven. Even a branch still at its pre-dispatch SHA is not proof of non-effect — the delete could have succeeded and a third party recreated it there. Each refusal persists `verification=insufficient_attribution` with its class, so a permanent correct refusal is distinguishable from a provider outage. A named operator may accept any non-correlated observation; the safe descriptor gained a fifth field carrying the class, validated identically in four places, and reattestation compares every stable field so a relabelled descriptor is refused. The commit message binds operation identity through its canonical digest — reusing one key with a different message is now a conflict — while the server's random correlation stays out of every fingerprint. Canonicalization removes trailing whitespace-only *lines* and leaves the final retained line untouched, so a message differing only by a trailing space is a different request; the inverse check uses the same line-based rule, so apply and strip cannot drift. The correlation **is** persisted, deliberately: it is an attribution token, not a credential. |
| Operator reconciliation API | **Remediated (working tree)** | Unified-ledger and GitHub gateway list/inspect/observe-evidence/reconcile/resolve are dual-authenticated, exact-project/principal scoped, audited, and refuse shared credentials. Migration 024 prevents cross-tenant GitHub key collisions and recovery disclosure. The observation endpoint returns only a fresh bounded descriptor from the server-owned read verifier; terminal resolution reattests it, so operator assertions alone fail closed. External repository scope and canonical lifecycle project UUID linkage are validated separately. |
| Scoped unified operator recovery unreachable | **Remediated 2026-08-05 (found the same day)** | Found while fixing the automatic-reconciliation row above. `routes/recovery.py::_candidate` carried the same cross-namespace comparison (`execution_scope = execution[1] or "__default__"` against the normalized project **scope**), so a scoped unified UNKNOWN row could never be selected. The consequence was worse than cosmetic and not symmetrical with the GitHub path: `GET /recovery/operations` **lists** those rows because it never calls `_candidate`, while inspect and resolve both 404 — in any scoped deployment an operator could see unified UNKNOWN work and could not act on it, and the automatic path could not reach it either, leaving it unresolvable through the API entirely. `_candidate` now applies the same `api_project_scopes` bridge and the same two-branch invariant as `due_candidates`, plus the action↔execution project/session/run agreement it never had and session/run ownership validation. Covered by `tests/test_recovery_routes.py` (scoped inspect + resolve, 11 single-column negatives, cross-principal and cross-scope isolation). `_github_candidate` was already correct — it compares `executions.project_id` to `actions.project_id`, UUID to UUID — and is unchanged. **Maintenance note:** the invariant is now expressed twice, in SQL (`due_candidates`) and in Python (`_candidate`); they are deliberately not shared, because the two run in different transaction and trust contexts, and they must be changed together. |
| SDK and API completeness | **Remediated (working tree)** | Execution retry, persistent authenticated session/run lifecycle, atomic decision hierarchy linkage, the seven-operation GitHub gateway, and guarded filesystem/shell/Git executors all have authenticated live HTTP and standalone typed SDK workflows. |
| Observer `max_files` | **Remediated (working tree)** | Diff headers and independent changed-path lists are capped; overflow records `max_files`, truncates bounded processing, and marks coverage incomplete. |
| Git mutation coverage | **Remediated (working tree)** | Commit and push are the only typed guarded Git mutations. The authenticated API, SDK, enum, request union, facade, and executor remain closed to those operations; every canonically resolved Git CLI invocation (including branch, checkout/switch, reset, rebase, merge, tag, staging/index mutations, aliases, plumbing writers, unsafe global options, unknown commands, and apparent inspections with possible optional writes/helpers) is structurally denied through the shell facade before policy, approval, or spawn. Direct process bypass outside the broker remains the separate containment gate. |
| Git transport/config hardening | **Remediated (working tree)** | Effective push URLs, protocols, hosts, rewrites, multiple push URLs, unsafe local config, ambient `GIT_*`, and helpers are fail-closed and revalidated. Push execution uses the immutable approved source OID and validated URL, so a late source-ref or remote-config race cannot redirect it. A fixed askpass helper reads a bounded file-mounted token without putting it in Flask config, argv, or environment. Commits use a private index of the approved tree, immutable capability-bound parents, plumbing-only creation, server-owned identity, and expected-old branch-ref CAS. Late index/ref/config/attributes changes cannot alter the committed tree or overwrite a concurrent ref. |
| Production GitHub gateway | **Remediated (working tree)** | Authenticated typed routes, server-owned credentials/repository allowlists, all seven SDK operations, approval-safe replay, deployment-egress isolation, and a real disposable public-repository push/create-PR proof have passed. |
| OS/process/network containment | **Remediated (working tree; external release record pending)** | The route-only proxy, service roles, and containment overlay isolate the SDK agent from backend networks, authority mounts, Git, reusable credentials, and provider egress. The live Docker negative proof and real contained edit/test/stage/commit/push/PR workload passed. The release job depends on the non-skippable Docker check; a green Actions record and required-check setting remain. |
| Production-shaped end-to-end proof | **Partial — expanded external record pending** | Real disposable GitHub edit/test/stage/commit/push/PR, two authenticated approval/restart boundaries, terminal replay, complete linkage/audit verification, credential non-persistence, and authenticated rejection with no downstream dispatch pass. Local real-HTTP evidence also covers a post-PR terminal-report crash resolved from a server-owned GET without redispatch, a pre-dispatch GitHub 503 fenced retry, transient SQLite failure, a lost successful run-creation response after commit, two concurrent terminal callers, and two callers synchronized after both observe the same RUNNING run. Actions run `30764083414` captured the original exact six-case green artifact. CI now also requires the exact hash-bound 45-cell mutation matrix; its green expanded record and the required-check setting remain. |

### Reassessment verification

The production rejection continuation added a distinct terminal outcome at the
guarded runtime boundary and a workflow-level `stage=stopped` checkpoint. Its
focused authorization/workflow group is **35 passed**, the real-HTTP rejection
proof is **1 passed**, and touched production-source lint is **10.00/10**. The
proof records an authenticated named reviewer, a cancelled run, an ended
session, and zero shell/Git/GitHub success events.

The Gate 5 failure/replay continuation adds production-shaped real-HTTP proofs
for four distinct boundaries. Post-PR terminal-report failure becomes linked
UNKNOWN and is resolved from fresh server-owned GitHub GET evidence with exactly
one provider POST (**1 passed in 26.05s**). A GitHub preflight 503 releases and
fences the pre-dispatch claim before one successful mutation, followed by two
terminal duplicate replays (**1 passed in 25.10s**). A transient SQLite failure
before session persistence and a deliberately lost run-creation response after
durable commit replay into exactly one session and one run (**1 passed in
23.58s**). Finally, two callers synchronized after both receive the same RUNNING
run complete through one commit and one PR without UNKNOWN executions (**1 passed
in 24.67s**). The consolidated recovery/API/SDK/preflight/push/workflow unit group
is **57 passed in 9.80s**; the database/API plus in-flight pair also passes
together (**2 passed in 47.18s**). Touched production-source lint is **10.00/10**.

The release-runner continuation adds `phase1-release-evidence` as a distinct CI
check that depends on both ordinary build/test and non-skippable Docker containment.
It executes the six production cases in separate processes and uploads their JUnit
reports plus a 90-day manifest artifact. The manifest validates an exact all-green
case set, refuses skips and extras, hashes every report, and binds the evidence to
the commit and Actions run identity. The original six-case contract produced a
green retained artifact in Actions run `30764083414`. The expanded contract keeps
those six cases stable and additionally validates and hashes the exact 45-cell
guarded-mutation JUnit matrix. Manifest/YAML contract regressions are **9 passed
in 0.26s** and script/test lint is **10.00/10**. A green Actions artifact for the
expanded contract and the required branch-protection configuration remain
external evidence.

The following focused command was run against the current working tree with an
isolated workspace `--basetemp`:

```text
domain identifiers, Docker config, migration runner, SQLite substrate,
operation ledger, decision idempotency, approval authorization/policy binding,
capability recovery, audit protocol v2, guarded facade authorization,
and reconciler suites

351 passed, 8 skipped, 1 xfailed in 93.21s
```

That historical run contained the strict xfail which pinned the gateway
capability recovery/lease gap. The continuation batch closes that xfail with
leased, fenced single-owner recovery. Current lint verification:

```text
python -m pylint src/
10.00/10, exit 0
```

The CI-equivalent non-performance/non-Docker suite was rerun sequentially with
an isolated base temp after the complete matrix landed: **3237 passed, 5 skipped,
13 deselected in 508.48s**, with **89.33%** total coverage against the 80% gate.
The Docker boundary remains owned by its separate non-skippable CI job.

### Current exit-criteria decision

| Exit criterion | Current verdict | Change since original audit |
|---|---|---|
| 1. Blocked actions cannot execute | **Pass in implemented production topology** | Guarded paths, live container bypass proof, complete real workflow, and the production-shaped authenticated rejection proof pass without a direct mutation route. |
| 2. Escalated actions pause for real approval | **Pass** | The real contained workflow paused at shell and staging across separate container runs and resumed only after named authenticated operator approvals. |
| 3. Approval resumes or stops exactly once | **Pass in implemented production topology** | Approval/resume, completed-workflow replay, authenticated rejection with zero downstream dispatch, post-PR crash recovery, concurrent terminal replay, and synchronized in-flight whole-workflow duplicates pass. |
| 4. Every outcome is durably stored and auditable | **Pass in implemented gateway paths** | Ambiguous outcomes are durably stored with linked safe evidence. Workflow dispatch stores correlation intent before mutation and can attribute a lost response from one exact run match; inconclusive evidence remains UNKNOWN. |
| 5. Duplicate requests cannot duplicate execution | **Pass in implemented production topology** | Whole-workflow synchronized and terminal duplicates share one mutation pipeline, one commit, and one provider POST. The exhaustive 45-cell guarded-mutation matrix separately proves every filesystem/shell/Git mutation across replay, concurrency, conflict, takeover/fencing, and post-dispatch ambiguity with one dispatch. Decision and the closed GitHub surface retain their scoped replay/fencing suites. |
| 6. Outages have defined, implemented, tested behavior | **Partial** | SQLite, migration, ledger, scheduled automatic UNKNOWN reconciliation, authenticated operator resolution, concrete GitHub read verification, fenced remote-worker token propagation, and automatic server-owned heartbeats exist. Provider evidence errors preserve UNKNOWN, observe bounded retry, and keep sweep health unsuccessful; conclusive recovery is atomic and never redispatches. Production-shaped evidence covers a GitHub preflight 503, post-PR reporting crash, transient SQLite failure before persistence, and a lost HTTP response after durable run creation. Workflow-dispatch lost-response recovery is implemented and locally tested; its production-shaped release evidence remains to be captured. |
| 7. Every meaningful mutation is routed through controls | **Pass in demonstrated workflow** | The real disposable-repository edit/test/stage/commit/push/PR ran through authenticated guarded routes, while Docker tests proved the agent lacked direct filesystem, Git, provider, credential, and egress paths. |

**Current Phase 1 release gate: NOT MET.**

The next release-critical sequence is to push the candidate, capture a green
`phase1-release-evidence` artifact, and configure branch protection to require that
named check alongside the existing build and containment jobs. Workflow dispatch
must remain limited to workflows satisfying the enforced correlation contract;
zero or multiple recovery matches remain operator-visible UNKNOWN.

## Original executive verdict (2026-07-31)

> Historical snapshot: the sections below preserve the findings, evidence,
> verification results, and recommended sequence as recorded on 2026-07-31.
> Their original `Status` labels and matrices are superseded by the 2026-08-01
> reassessment above.

**NO — Phase 1 is not enforcement-ready.**

The repository contains substantial, thoughtfully tested control-plane
machinery. The canonical `AgentRuntime` path correctly evaluates policy, waits
for persisted approval, mints a scoped capability, records execution state, and
then invokes a guarded connector. Execution transitions use compare-and-swap,
approval resolution is race-safe, audit records are hash chained and protected
by append-only database triggers, and the isolated GitHub gateway uses typed
operations and a constrained HTTP transport.

Those strengths do not establish an enforceable system boundary:

1. The public standalone filesystem, shell, and Git facades let a caller supply
   an arbitrary `ActorIdentity` as an approver and mint an approver capability
   without consulting a persisted approval. An untrusted agent can therefore
   self-authorize an `ESCALATE` result.
2. The production image is Python 3.12, while core domain identifiers call
   `uuid.uuid7()`, which requires Python 3.14. The deployed application cannot
   execute its main decision and execution paths as configured.
3. The GitHub gateway is not composed into the Flask application and has no
   production HTTP route. Its guarantees are only reachable in-process.
4. The decision endpoint ignores `Idempotency-Key`, and the runtime creates a
   fresh action and execution for every invocation. Identical retries can
   execute a side effect twice.
5. The SDK does not expose sessions/runs or guarded operations end to end. It
   can report an execution, but does not force an external agent to wait for
   authorization before performing the underlying operation.
6. Post-side-effect reporting failures and GitHub uncertainty can leave
   persisted executions in `executing` or `failed` when the true external
   outcome is unknown. There is no automatic recovery worker.

These are control-boundary failures, not documentation or polish issues.
Shipping the system as an agent supervisor would create a false assurance of
enforcement.

## Severity summary

| Severity | Count | Summary |
|---|---:|---|
| Critical | 3 | Self-approval bypass; production Python incompatibility; GitHub gateway absent from deployed composition |
| High | 7 | Decision/runtime duplicate execution; incomplete unknown-outcome handling; external-agent SDK sequencing bypass; no OS/network containment; stale-policy capability risk; incomplete GitHub recovery; non-canonical standalone persistence |
| Medium | 7 | Incomplete SDK/resources; approval identity self-assertion; ignored approval conditions; observer limits gap; incomplete operation coverage; weak audit linkage; absent end-to-end governed PR path |
| Low | 2 | Stale SDK documentation; one lint failure |

## Release-blocking findings

### P1-01 — Standalone guarded facades permit self-approval

**Severity:** Critical  
**Status:** Reproduced  
**Affected:** Filesystem, shell, Git

`GuardedFilesystem.authorize`, `GuardedShell.authorize`, and
`GuardedGit.authorize` accept an `ActorIdentity` supplied by the caller and
issue an approver capability. `CapabilityRegistry.issue_approver` validates the
shape and binding of the capability, but does not establish that the actor has
approval authority or that an approved, persisted approval exists.

Relevant code:

- `src/voscus/guarded_files/service.py:173`
- `src/voscus/guarded_shell/service.py:114`
- `src/voscus/guarded_git/service.py:205`
- `src/voscus/capabilities.py:363`

Disposable-workspace proof:

```text
escalated_then_self_authorized=True
mutation_executed=True
persisted_approvals=0
persisted_decisions=0
audit_outcome=succeeded
```

The probe assessed a recursive deletion as `ESCALATE`, used an agent-created
actor as the “approver,” and successfully deleted the target. No approval or
decision existed in the database.

`BLOCK` remains rejected by these authorization methods, but the human approval
boundary for `ESCALATE` is broken. The canonical `AgentRuntime` does wait on a
persisted approval; the alternate public path makes that protection optional.

**Required remediation:** Remove caller-minted approver capabilities. Accept
only an approval record identifier, load it from the trusted store, verify its
terminal approved state, actor provenance, decision/action binding, policy
binding, conditions, expiry, and one-time consumption in the same transaction
that authorizes execution. Deprecate or make the standalone authorization
facades trusted-internal only.

### P1-02 — Production runtime cannot generate domain identifiers

**Severity:** Critical  
**Status:** Reproduced

`Dockerfile:1` selects `python:3.12-slim`. Core code in
`src/voscus/domain_model/common.py:87` calls `uuid.uuid7()`, which is only
available in Python 3.14+. Execution-related suites fail under the Python 3.13
test launcher for the same reason, so the configured Python 3.12 image is also
incompatible.

The SDK already contains a portable UUIDv7 implementation and explicitly
documents this compatibility constraint in
`src/voscus_sdk/identifiers.py`.

**Required remediation:** Either adopt the portable identifier implementation
throughout core or make Python 3.14 the explicit, tested production baseline.
Add a container smoke test that creates a decision and execution.

### P1-03 — GitHub gateway is not reachable in the deployed application

**Severity:** Critical  
**Status:** Remediated in the working tree; disposable-repository proof remains

The original composition trace found only webhook handling. The working tree now
constructs `GitHubGateway`, `GitHubCredential`, and `HttpxTransport` when the
server-owned credential and repository allowlist are complete. Authenticated
`POST /github/operations` and `client.github.execute(...)` expose all seven typed
operations without accepting caller credentials, URLs, methods, or headers.

Relevant code:

- `src/voscus/app.py`
- `src/voscus/github_gateway/service.py:62`
- `src/voscus/routes/`

Targeted tests cover all seven HTTP/SDK request shapes, fail-closed partial
configuration, actor/project/idempotency binding, and the real gateway's nonblocking
approval/retry path with exactly one recorded mutation. No live GitHub credential was
used during remediation, so the disposable-repository demonstration and deployment
egress proof remain required under Gate 5/P1-07.

**Required remediation:** Add an authenticated production composition and typed
routes, bind the actor and repository allowlist server-side, keep credentials
server-only, and demonstrate all seven operations against a disposable
repository. Add deployment egress controls so the agent cannot call GitHub
directly.

### P1-04 — Decision retries are not idempotent

**Severity:** High  
**Status:** Reproduced

The SDK attaches `Idempotency-Key` to decision creation, but
`src/voscus/routes/decisions.py` does not read or persist the header.

Disposable Flask proof using the same request and key:

```text
statuses=200,200
persisted_decisions=2
```

A lost response followed by a retry can create duplicate actions, decisions,
and approval workflows.

**Required remediation:** Implement a durable idempotency ledger keyed by
authenticated principal, project, endpoint, and key; store a canonical request
fingerprint and response; reject key reuse with a different payload; and replay
the original response.

### P1-05 — Runtime retries can execute the same mutation twice

**Severity:** High  
**Status:** Reproduced

`AgentRuntime.execute` creates a new request ID and does not accept a caller
idempotency key. Each call creates a new action, decision, and execution.

Disposable guarded-filesystem proof:

```text
execution_ids_distinct=True
persisted_executions=2
guarded_execute_events=2
```

The execution service has a good uniqueness constraint for supplied execution
idempotency keys, but the runtime does not use it. This protects one storage
API while leaving the real orchestration entry point unprotected.

**Required remediation:** Require a stable operation idempotency key at the
runtime boundary, propagate it through decision, approval, execution, connector,
and audit records, and atomically claim it before side effects. Add sequential
and concurrent duplicate tests for every connector.

### P1-06 — Unknown post-side-effect outcomes are not persisted correctly

**Severity:** High  
**Status:** Confirmed by trace

If the connector succeeds but terminal success reporting fails,
`AgentRuntime` returns an `UNKNOWN` result and appends a reconciliation audit
event, but does not transition the persisted execution from `executing` to
`unknown`. The same inconsistency can occur if failure reporting fails.

Relevant code:

- `src/voscus/agent_runtime/runtime.py:153`
- `src/voscus/agent_runtime/runtime.py:187`
- `src/voscus/agent_runtime/runtime.py:189`

GitHub has a related uncertainty window: a remote mutation may complete before
the gateway marks the ledger/execution terminal. Transport failure after the
remote side effect may be recorded as failed even though the outcome is
unknown. A crash can leave the idempotency ledger active indefinitely.

**Required remediation:** Persist `unknown` in a separately recoverable
transaction, record an external correlation identifier, and run an automatic
reconciliation worker. Do not convert ambiguous transport failures to a known
failure. Define operator resolution and safe retry rules.

### P1-07 — External agents are not forced through the control point

**Severity:** High  
**Status:** Architectural

The SDK can request decisions, wait for approvals, and report executions, but
it does not expose guarded filesystem, shell, Git, or GitHub operations. There
are no live session/run routes. An external agent can perform a mutation first
and report it afterward. In-process agents can also call `pathlib`,
`subprocess`, Git, or network libraries directly; the application supplies no
OS-level filesystem, process, or egress containment.

The GitHub documentation correctly notes that direct-network prevention
requires deployment egress controls, but equivalent enforcement is needed for
filesystem and process access too.

**Required remediation:** Choose and enforce one boundary:

1. run agents in a sandbox whose only mutation interfaces are the guarded
   services; or
2. proxy each capability through authenticated remote executors while removing
   direct filesystem/process/network authority from the agent.

Reporting APIs alone are not an enforcement mechanism.

## Canonical execution flow trace

The intended `AgentRuntime` sequence is:

```text
agent request
  -> connector observes and normalizes facts
  -> policy engine evaluates ALLOW/WARN/ESCALATE/BLOCK
  -> action and decision persist
  -> BLOCK: stop without execution
  -> ESCALATE: create approval and poll persisted state
       -> reject/cancel/expire: stop without execution
       -> approve: issue action-bound capability
  -> create execution
  -> authorize execution
  -> transition to executing
  -> connector verifies capability and performs operation
  -> report succeeded/failed/timed_out/unknown
  -> append audit events
```

This path is coherent for normal local operation. Approval polling resumes an
approved action and typed errors stop rejected, cancelled, or expired actions.
Execution transitions are centralized and compare-and-swap protected.

The enforceable flow actually has bypass branches:

```text
agent
  -> standalone facade authorize(agent_supplied_actor)
  -> approver capability
  -> connector side effect                [no persisted approval]

external SDK agent
  -> direct OS/network side effect
  -> optional report afterward            [sequencing not enforceable]

in-process agent
  -> pathlib/subprocess/http client
  -> side effect                           [outside all Voscus controls]
```

## Requirement verification matrix

| Requirement | Evidence | Result |
|---|---|---|
| One canonical `ALLOW/WARN/ESCALATE/BLOCK` vocabulary | Shared domain decision values and policy engine | Pass |
| Policy evaluation uses connector-observed facts | Filesystem bytes, staged diff, and parsed shell argv feed trusted observations | Pass |
| `BLOCK` cannot reach guarded executor | Runtime and connector tests/demos stop blocked actions | Pass in guarded paths |
| `ESCALATE` pauses pending human decision | `AgentRuntime` persists and polls approval | Pass in runtime path |
| Agent cannot approve its own escalation | Standalone facade accepts arbitrary actor and mints capability | **Fail** |
| Approval is durable and race-safe | CAS resolution, expiry, conflicting resolution returns 409 | Pass |
| Approved action resumes | Runtime and approval demos | Pass |
| Rejected/cancelled/expired action stops | Runtime typed terminal errors and tests | Pass |
| Approved action executes at most once | Same runtime request executes twice without a stable key | **Fail** |
| Execution states are explicit | pending, authorized, executing, succeeded, failed, cancelled, timed_out, unknown | Pass |
| Execution transitions are authoritative | Transition module + service + database CAS | Pass |
| Transition and audit write are atomic | Transactional service and rollback tests | Pass |
| Unknown side-effect outcome is durable | Runtime can return unknown while row remains executing | **Fail** |
| Crash recovery is automatic | No recovery/reconciliation worker | **Fail** |
| Decision API is idempotent | Header ignored; duplicate proof creates two rows | **Fail** |
| Execution API is idempotent | Durable key/index and fingerprint at direct execution API | Pass |
| Runtime is idempotent | No caller key propagation | **Fail** |
| Filesystem mutations are guarded | read/write/delete/mkdir/rename/move implemented | Partial |
| Shell mutations are guarded | parsed/normalized commands and scoped executor | Partial |
| Git mutations are guarded | commit and push implemented; other meaningful Git mutations absent | Partial |
| GitHub mutations are guarded | Seven typed operations implemented with fake transport | Partial |
| GitHub gateway is production reachable | No gateway composition or route | **Fail** |
| GitHub credentials are isolated | Token owned by gateway HTTP client; never supplied to operation payload | Pass in gateway |
| Direct GitHub network access is prevented | Requires deployment egress controls, not implemented here | **Fail** |
| Repository allowlist is server-enforced | Gateway configuration checks typed repository | Pass in gateway |
| GitHub redirects/proxies cannot escape policy | redirects disabled, `trust_env=False`, fixed API paths | Pass |
| GitHub replay cannot double-forward completed key | Ledger replays completed record | Pass |
| GitHub uncertain outcomes reconcile safely | Active record can remain indefinitely; no remote reconciliation | **Fail** |
| Audit is tamper-evident | Hash chain and append-only triggers | Pass |
| Audit is canonically linked to action/execution | Several guarded/gateway/reconciliation events use `action_id=None` | Partial |
| Audit avoids connector secrets | Normalizers and redaction tests; demo verifies planted secret absent | Pass for guarded paths |
| Generic agent payload cannot persist secrets | `/decisions` stores/audits caller payload before any complete content policy | **Fail** |
| Observer detects common secret material | AWS/private keys/GitHub/Slack/Google/bearer patterns | Pass |
| Observer is bounded and fail-safe | byte/time/line/match limits; timeout truncates/escalates | Partial |
| Observer enforces `max_files` | Configuration exists but is not applied | **Fail** |
| Policy version is recorded | Version and triggered rules persisted | Pass |
| Capability is bound to exact active policy | Digest omits rule conditions/reasons and executor does not compare current policy | **Fail** |
| SDK supplies authenticated reliable transport | auth/redaction/retry controls and stable idempotency key per retry | Pass |
| SDK exposes session/run lifecycle | Models exist; no live HTTP routes/resources | **Fail** |
| SDK exposes all guarded operations | No guarded fs/shell/Git/GitHub client operations | **Fail** |
| Deployed Python matches supported runtime | Docker 3.12 vs core Python 3.14 API | **Fail** |
| Complete governed task can reach a PR | No integrated session/run + GitHub production path | **Fail** |
| Outage behavior is defined and tested | Several local failures fail closed, but API/crash/unknown recovery is incomplete | **Fail** |

## Component findings

### Execution state and persistence

The strongest part of the implementation is the execution state machine.
Allowed transitions are centralized, writes use compare-and-swap, terminal
states are protected, and an execution idempotency index scopes keys by project.
The request fingerprint is designed to distinguish conflicting reuse without
including unstable request identifiers. Direct service tests cover concurrency
and audit rollback.

Gaps:

- Retry exists in `ExecutionService` but has no HTTP route despite an SDK method.
- Runtime creates an execution only after approval, so approval waiting is not
  represented as an execution state. That is acceptable if approval is the
  sole durable waiting record, but must be documented.
- The runtime does not propagate an idempotency key.
- Reporting failure does not reliably persist `unknown`.

### Approval workflow

List, detail, approve, reject, and cancel routes are live and admin protected.
Resolution is CAS-based, expiration is enforced, identical replay is
idempotent, and conflicting replay returns 409.

Gaps:

- The API accepts `conditions` but does not apply them to authorization.
- The request body can choose `reviewed_by`; the database records
  `identity_source="api_self_asserted"`. Authentication proves the API caller,
  but not the asserted reviewer value.
- There is no `approval_viewed` audit event.
- Standalone facade authorization bypasses the workflow completely.

### Guarded filesystem

Implemented operations are read, write, delete, mkdir, rename, and move.
Path normalization, root confinement, symlink defenses, snapshots, policy
assessment, scoped capabilities, and audit behavior are extensively tested.

Gaps:

- No bulk operation abstraction.
- The public authorization facade permits self-approval.
- Standalone operations do not create canonical action, decision, approval, and
  execution rows; audit events commonly have no `action_id`.

### Guarded shell

Commands are normalized into argv and policy observes parsed commands. The
executor checks capability bindings and audits outcomes. Demoed allow, warn,
escalate, and reject flows behave correctly through the runtime.

Gaps:

- The public authorization facade permits self-approval.
- An unrestricted agent process can invoke `subprocess` directly.
- Standalone execution is not represented by the canonical execution model.

### Guarded Git

The concrete mutation surface supports commit and push, including protected
branch and force-push policy behavior. Tests and the demo validate successful
commit/push plus rejected and approved protected operations.

Gaps:

- Status/add/branch/reset/checkout/rebase are not exposed as guarded Git
  operations. Some may be reachable through raw shell instead.
- The public authorization facade permits self-approval.
- No sandbox prevents direct invocation of the Git binary.

### GitHub gateway

The gateway defines exactly seven typed operations, uses fixed paths, keeps the
token in the HTTP client, disables redirects and environment proxy trust,
retains TLS verification by default, bounds streamed responses, checks the
repository allowlist, and has a durable forwarding ledger. Fake-transport tests
and the demo exercise approval and rejection.

Gaps:

- It is absent from production composition and routing.
- Gateway audit events use `action_id=None`, even after canonical action and
  decision creation.
- Forwarding, terminal execution reporting, audit, and ledger completion span
  separate commits, leaving crash windows.
- Ambiguous transport failures are not reconciled against the remote service.
- Deployment egress controls are required but not provided.

### Trusted observer

The observer detects common credential patterns and sensitive paths in exact
file content, staged diffs, and shell arguments. Entropy scanning is opt-in.
It records connector-observed provenance and has stable stop reasons. Total
bytes, diff lines, matches, and time are bounded.

Gaps:

- `max_files` is configured but never enforced.
- `max_bytes_per_file` flags a large file rather than acting as a scan bound.
- Diff scanning examines added content only. That is appropriate for secret
  introduction but should be explicit for other policy goals.

### Policy and capabilities

The decision vocabulary and engine are canonical. Policy version and triggered
rules are persisted. Single-worker deployment avoids inconsistent live policy
instances within the current architecture.

Gaps:

- Separate connector providers can load independently; there is no atomic
  cross-connector policy generation.
- Capability policy digest helpers cover policy name/version/rule IDs but omit
  full rule conditions and reasons.
- Executors do not verify the capability against the currently active policy,
  so a capability can survive a materially changed policy with the same
  identity fields.

### Audit

The audit chain is cryptographically linked and append-only at the database
layer. Event vocabulary and schema migration agree. Audit failure rollback is
tested.

Gaps:

- Standalone guarded, gateway, and reconciliation events frequently set
  `action_id=None`, preventing reliable relational reconstruction.
- Reconciliation records execution identifiers only in metadata.
- Generic decision payloads are persisted and included in action audit
  metadata; caller-supplied secret content is not universally rejected before
  persistence.

### SDK and API

Transport behavior is generally sound: secrets are redacted, mutating retries
require idempotency keys, the same key is retained across attempts, and request
IDs change per attempt.

Gaps:

- Sessions and runs are models only, with no HTTP resource lifecycle.
- Decisions, approvals, and most execution endpoints are live, but execution
  retry routing is absent.
- No SDK operation invokes the guarded connectors or GitHub gateway.
- SDK documentation still describes approvals as future work.
- The server ignores the SDK idempotency key for decision creation.

## Bypass inventory

| Bypass | Prerequisite | Consequence | Mitigation required |
|---|---|---|---|
| Agent supplies itself as approver to standalone facade | Access to public facade object | Executes `ESCALATE` without human approval | Trusted approval-store lookup and one-time consumption |
| Direct `pathlib`/OS filesystem mutation | Agent shares host authority | No policy, approval, execution, or audit | Filesystem sandbox and brokered mounts |
| Direct `subprocess` or Git binary | Agent has process execution | Bypasses shell/Git controls | Process sandbox and brokered command runner |
| Direct HTTP/GitHub client | Agent has egress | Bypasses gateway and credential policy | Network namespace/egress allowlist; gateway-only route |
| Perform operation, then call SDK report | External agent controls operation | Approval sequencing is advisory | Remote guarded executor owns side effect |
| Retry runtime request | No stable key | Duplicate side effect | End-to-end durable idempotency |
| Reuse capability after policy changes | Same policy identity fields | Authorization may reflect stale rules | Full policy digest and active-policy validation |

## Verification results

### Automated suites

| Command/scope | Result | Interpretation |
|---|---:|---|
| Full suite under `python -m pytest` (Python 3.14) | **2669 passed, 13 skipped, 3 deselected** | Logic suite is broad and green in the supported local interpreter |
| SDK focused suite under Python 3.14 | **149 passed** | SDK models/transport/resources tested |
| Execution focused suites | **160 passed, 1 skipped** | State machine and persistence strong |
| Guarded filesystem suites | **165 passed, 3 skipped** | Broad local connector coverage |
| Guarded shell suites | **104 passed, 1 skipped** | Broad local connector coverage |
| Guarded Git suites, isolated rerun | **50 passed** | Logic passes; grouped Windows run was flaky |
| GitHub gateway/transport suites | **139 passed** | Fake transport and gateway behavior covered |
| Approval/runtime/observer/audit group | **205 passed** | Canonical local flow covered |
| Performance tests | **3 passed** | Defined performance checks pass |
| Coverage run | **91.63%**; 2662 passed, 7 failed | Threshold exceeded; failures were Windows subprocess handle errors |
| Pylint `src/voscus` | Rating **10.00/10**, exit 1 | One 103-character line violates 100-character limit |

The coverage run's seven failures and an earlier grouped Git run were
`WinError` invalid-handle failures in subprocess-oriented tests. Isolated
reruns passed. They are test-environment portability/flakiness issues, not
evidence that the relevant control works or fails in production.

Running suites via the standalone `pytest` executable selected Python 3.13 and
reproduced the core compatibility defect: the execution group produced
**72 failures, 88 passes, 1 skip**, all centered on missing `uuid.uuid7`.
Using `python -m pytest` selected the project's Python 3.14 environment.

Docker was unavailable on the audit host, so a container build/run could not be
performed. Static runtime incompatibility is decisive without that build:
Python 3.12 does not provide the API invoked by core.

### Demos

| Demo | Result |
|---|---|
| `agent_runtime_demo.py` | WARN filesystem write and ALLOW shell executed; rejected recursive deletion stayed intact; approved deletion ran; audit chain valid |
| `approval_demo.py` | Approval retrieval worked; approved delete ran; rejected delete stayed intact; audit chain valid |
| `guarded_git_demo.py` | Commit and feature push ran; rejected protected force push did not; approved protected push ran; audit chain valid |
| `trusted_observer_demo.py` | Planted AWS material blocked, CI case escalated, benign content allowed, deletion warned; secret absent from audit |
| `github_gateway_demo.py` | All seven decisions exercised via fake transport; rejected operations were not forwarded; approved operations were |
| `github_gateway_real_demo.py --setup-only` | Failed closed: `VOSCUS_DEMO_GITHUB_OWNER is required` |

No real GitHub credentials or allowlist/demo repository variables were present:

```text
VOSCUS_GITHUB_TOKEN=False
VOSCUS_GITHUB_ALLOWED_REPOSITORIES=False
VOSCUS_DEMO_GITHUB_OWNER=False
VOSCUS_DEMO_GITHUB_REPOSITORY=False
```

Accordingly, no claim of real-network GitHub enforcement is made.

### Adversarial probes

1. **Self-approval probe:** An escalated recursive filesystem deletion was
   authorized with an agent-supplied actor, executed, and audited as succeeded
   with zero persisted approvals and decisions.
2. **Decision replay probe:** Two identical `/decisions` requests with the same
   `Idempotency-Key` returned 200 and persisted two decisions.
3. **Runtime replay probe:** Two identical runtime filesystem writes generated
   distinct execution IDs, two execution rows, and two guarded execution audit
   events.

Disposable probe directories were removed after verification.

## Failure and outage behavior

| Failure | Current behavior | Assessment |
|---|---|---|
| Policy cannot load at startup | Startup fails; missing runtime provider can return 503 | Generally fail closed |
| Database unavailable before authorization | Request fails before controlled side effect | Fail closed in canonical path |
| Approval service unavailable | Runtime cannot observe approval | Pauses/fails, but external agent containment absent |
| Observer exceeds time/size limits | Stops with stable reason and escalates/truncates | Mostly safe; `max_files` gap |
| Git unavailable | Operation fails/escalates according to operation path | Fail closed locally |
| GitHub API fails before known side effect | Typed failure | Generally safe |
| GitHub transport fails after possible side effect | Can be recorded failed though truth is unknown | Unsafe/incomplete |
| Process crashes during connector operation | Execution/ledger may remain active/executing | No automatic recovery |
| Terminal result persistence fails | Runtime may return unknown without persisting unknown | Inconsistent |
| Voscus API unavailable to external SDK agent | SDK errors/retries; agent still has direct mutation authority | Enforcement not guaranteed |

## Phase 1 exit criteria

| Exit criterion | Verdict | Reason |
|---|---|---|
| 1. Blocked actions cannot execute | **Fail overall** | Verified inside guarded local paths, but direct OS/network bypasses and unreachable production GitHub path remain |
| 2. Escalated actions pause for real approval | **Fail** | Runtime does; standalone facades permit self-approval |
| 3. Approval resumes or stops an action exactly once | **Fail** | Correct within one runtime workflow, but runtime replay executes twice |
| 4. Every outcome is durably stored and auditable | **Fail** | Reporting failures can leave `executing`; standalone events lack canonical records/linkage |
| 5. Duplicate requests cannot duplicate execution | **Fail** | Reproduced at decision and runtime boundaries |
| 6. Outages have defined, implemented, tested behavior | **Fail** | Crash, ambiguity, and reconciliation behavior incomplete |
| 7. Every meaningful agent mutation is routed through controls | **Fail** | Direct filesystem/process/network authority and partial SDK/connector surfaces |

**Phase 1 release gate: NOT MET.**

## Required remediation sequence

The order matters because later proof is meaningless until the enforcement
boundary is real.

### Gate 0 — Fix the runnable baseline

1. Align production and test Python versions or use portable UUIDv7.
2. Add a Docker build and container smoke test covering decision, approval,
   execution creation, and one guarded operation.
3. Make the Windows subprocess suite reliable so a green run is reproducible.

### Gate 1 — Establish a single non-bypassable authority boundary

1. Remove or restrict standalone caller-minted approval APIs.
2. Make approval capabilities derivable only from a persisted, authenticated,
   approved record.
3. Consume approval authorization once, atomically with execution claim.
4. Sandbox agent filesystem, process, credential, and network access.
5. Route all mutations through guarded executors; treat SDK reporting as
   telemetry, not authorization.

### Gate 2 — Make requests and side effects exactly-once

1. Require one stable operation key at the outermost agent boundary.
2. Propagate it through action, decision, approval, execution, connector,
   gateway ledger, and audit.
3. Implement request fingerprints and response replay on `/decisions`.
4. Add sequential and concurrent replay tests for every operation.
5. Bind capabilities to the complete policy digest and current active policy.

### Gate 3 — Make uncertainty recoverable

1. Persist `unknown` whenever terminal reporting is ambiguous.
2. Add leases/heartbeats for active executions and gateway ledger claims.
3. Implement a reconciliation worker and operator APIs.
4. Correlate GitHub operations to remotely queryable state where possible.
5. Document and test safe retry behavior for each failure window.

### Gate 4 — Complete production integration

1. Compose authenticated GitHub gateway routes and server-owned credentials.
2. Add real session/run APIs and SDK resources.
3. Add SDK guarded-operation clients that invoke server-owned executors.
4. Complete the Git mutation surface or explicitly deny unsupported mutations.
5. Enforce observer `max_files` and all configured bounds.
6. Link every audit record to canonical action, approval, and execution IDs.
7. Derive reviewer identity from authentication; enforce approval conditions.

### Gate 5 — Prove the product claim

Run one disposable, production-shaped task from session creation through:

```text
read files
-> edit
-> run tests
-> commit
-> push
-> open/update PR
```

The proof must include:

- a blocked action that cannot execute;
- an escalated action that remains paused across process restart;
- authenticated approval and rejection;
- exactly-once replay under sequential and concurrent duplicate requests;
- process crash after side effect but before terminal reporting;
- API/database/GitHub outage and reconciliation;
- complete action/decision/approval/execution/audit linkage;
- a real GitHub disposable repository;
- evidence that the agent has no direct mutation or egress path.

Only after all seven exit criteria pass in that environment should Phase 1 be
described as enforcement-ready.

## Original final assessment (2026-07-31)

This codebase is a strong prototype of the control-plane concepts and has an
unusually broad test corpus. It is not yet a trustworthy enforcement boundary.
The critical flaw is not that individual checks are absent; it is that callers
can choose paths where those checks are advisory or bypassed. Phase 1 should
remain blocked until approval authority, production composition, exactly-once
execution, sandbox containment, and unknown-outcome recovery are enforced and
demonstrated end to end.
