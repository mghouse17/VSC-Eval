# Phase 1 Full Codebase Audit

**Audit date:** 2026-07-31  
**Scope:** `VoscusPhase0` execution control, agent supervision, approvals,
guarded filesystem/shell/Git operations, GitHub gateway, observer, policy,
audit, persistence, SDK, failure handling, and release exit criteria.  
**Method:** Static trace, targeted adversarial probes, demos, focused suites,
full test suite, coverage, lint, and deployment-composition review.  
**Change policy:** Audit only. No product remediation was implemented.

## Executive verdict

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
**Status:** Confirmed by composition trace

The Flask composition root wires webhook handling but never constructs
`GitHubGateway`, `GitHubCredential`, or `HttpxTransport`. No route exposes a
gateway operation. The gateway exists only as an in-process class and in demos
and tests.

Relevant code:

- `src/voscus/app.py`
- `src/voscus/github_gateway/service.py:62`
- `src/voscus/routes/`

The seven typed operations work against the fake transport, but no production
agent or SDK client can reach those controls.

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

## Final assessment

This codebase is a strong prototype of the control-plane concepts and has an
unusually broad test corpus. It is not yet a trustworthy enforcement boundary.
The critical flaw is not that individual checks are absent; it is that callers
can choose paths where those checks are advisory or bypassed. Phase 1 should
remain blocked until approval authority, production composition, exactly-once
execution, sandbox containment, and unknown-outcome recovery are enforced and
demonstrated end to end.
