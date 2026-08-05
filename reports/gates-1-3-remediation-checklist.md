# Gates 1–3 remediation checklist

Live working document. Authoritative criteria:
`reports/phase-1-full-codebase-audit-2026-07-31.md` lines 607–632.

Status vocabulary: **DONE** (change landed + a test that fails without it) ·
**PARTIAL** (some criteria met, named gaps) · **OPEN** (not started) ·
**OUT OF SCOPE** (explicitly excluded, never counted as met).

A criterion is not DONE because code exists. It is DONE when a test fails
without the change.

---

## Gate 1 — Non-bypassable authority

| # | Criterion | Evidence now | Required change | Proving test |
|---|---|---|---|---|
| 1.1 | No public `authorize()`; no caller-supplied `capability=` | **DONE** — `grep "def authorize" src/voscus/guarded_*/service.py` → none; no `capability: … \| None = None` on any facade method | landed in an earlier pass | `tests/test_guarded_files_authorization.py`, `tests/approval_flow_support.py` (a test cannot mint a capability either) |
| 1.2 | Capability only from authenticated, persisted, approved state; **fail closed on policy** | **DONE this pass** — was `active_policy_version: str \| None = None` guarded by `if … is not None`, and all 3 call sites passed `getattr(…, None)`, so missing policy silently skipped the check | parameter is mandatory; `not active_policy_version` → refuse; `_require_policy_version()` at each call site refuses rather than returning None | `tests/test_approval_policy_binding.py` (9 tests, incl. `test_active_policy_version_has_no_default`) |
| 1.3 | Close the post-commit capability-mint window (runtime **and** GitHub gateway) | **DONE** — both runtime and gateway recover a consumed approval only while its execution is still `authorized` (never dispatched). Gateway replacement ownership is leased and fenced, and exactly one retry may reissue and proceed. | `recover_consumed_approval()` plus migrations 019/021; the former strict xfail is now a normal passing regression | `tests/test_capability_mint_recovery.py`, `tests/test_github_gateway_leases.py`, `tests/test_migration_019_capability_reissue.py` |
| 1.4 | Agent isolation (fs / process / credential / network) | **DONE** — the Docker agent is SDK-only, has no workspace/Git/provider/operator credential or provider network, and reaches only the route allowlist; executor roles split workspace, Git transport, and GitHub authority | implemented by `Dockerfile.agent`, `docker-compose.containment.yml`, service roles, and the route-only proxy | `tests/test_containment_boundary.py` plus the live Docker containment and real disposable-repository workflow proofs |
| 1.5 | Every mutation through the governed runtime with correctly linked audit | **DONE this pass** — routing was already done; linkage was not. `_commit_event`/`_audit` hardcoded `action_id=None` across all four services and both executors, covering post-persistence events (`*_evaluated`, `*_blocked`, `*_authorization_required`, `*_executed`, `*_failed`, `github_gateway_forwarded`/`_succeeded`) | `AgentRuntimeError` gained `action_id`; every facade/executor/gateway audit helper takes and forwards `action_id`/`decision_id`/`escalation_id`; `ACTION_LINKAGE_PENDING` emptied and `_GOVERNED_STAGE` now **requires** `action_id` + `decision_id` | `tests/test_audit_protocol_v2.py` — `test_action_linkage_debt_stays_paid`, `test_connector_stage_events_require_action_and_decision` (19 event types), `test_preflight_rejections_still_need_no_action` |

## Gate 2 — Idempotency and replay

| # | Criterion | Evidence now | Required change | Proving test |
|---|---|---|---|---|
| 2.1 | Caller-provided outer operation key required for mutations, propagated end to end | **DONE** — `AgentRuntime.execute` and every filesystem, shell, and Git facade method require `operation_key`. Mutations claim the principal/project/connector-scoped ledger before stateful preflight; the ledger links action, decision, approval, and execution, execution claims the same key, connectors derive content-safe fingerprints, and audit stores only the key's SHA-256 digest. GitHub retains its required gateway key. | implemented in `agent_runtime`, connector adapters, and guarded facade boundaries | `tests/test_outer_operation_idempotency.py` proves required signatures, complete relational linkage, raw-key/content exclusion, replay/conflict, approval resume, takeover, concurrency, and one dispatch |
| 2.2 | `/decisions` atomic; never 200 when ledger finalization failed | **DONE** — action, decision, audit events, and `claimed -> evaluated -> responded` now share one owned transaction. A finalization failure rolls the domain writes and intermediate ledger state back, releases the key, and returns 503. | implemented in `routes/decisions.py` | `test_decision_and_ledger_finalization_are_one_atomic_transaction` injects failure on the second transition and proves zero actions/decisions plus a resumable ownerless claim |
| 2.3 | Sequential + concurrent replay for **every** governed mutation | **DONE** — the exhaustive matrix covers filesystem write/delete/mkdir/rename/move, shell execute, and Git stage/commit/push against sequential replay, synchronized two-connection replay, conflicting key reuse, expired-owner takeover with stale-owner fencing, and post-dispatch terminal ambiguity. Every cell proves one execution and one connector dispatch; UNKNOWN replay never redispatches. Enum-drift guards make a newly added filesystem or Git mutation fail collection until it has a row. GitHub's closed seven-operation surface retains its gateway-specific replay, conflict, lease, fencing, and UNKNOWN tests. | landed in the complete guarded-mutation matrix and retained release-evidence contract | `tests/test_mutation_adversarial_matrix.py` (45 cells), `tests/test_outer_operation_idempotency.py`, `tests/test_github_gateway_runtime.py`, `tests/test_github_gateway_leases.py` |
| 2.4 | Policy digests complete and deterministic | **DONE** — all four connectors import one canonical digest over ordered effects/rules, exact/regex/specialized conditions, reasons, defaults, and evaluator configuration. Executors compare the active digest after capability claim and before provider dispatch. | `src/voscus/policy_binding.py`; executor dispatch checks | `tests/test_policy_digest_binding.py` and the pre-dispatch GitHub regression prove same-id/version behavior changes alter the digest and stale policy makes zero transport calls |
| 2.5 | Transaction ownership tracked per connection | **DONE this pass** — was a single boolean `ContextVar`, so `owned_transaction(conn_a)` made `unit_of_work(conn_b)` skip its commit and **silently drop conn_b's write** | ownership is a frozenset of connections; `transaction_is_owned(conn)` takes the connection | `tests/test_txn_ownership.py` (9 tests, incl. the two-connection commit case and the thread-isolation case) |
| 2.6 | Busy-retry safety beyond shallow AST | **PARTIAL** — `tests/test_sqlite_substrate.py::test_retry_is_never_applied_to_a_closure_that_dispatches` resolves the retried callable and rejects dispatch calls, but only inspects that function body — a helper it calls could still dispatch | transitive call-graph walk, or design-level separation with a marker type | partial |

## Gate 3 — Unknown outcomes and recovery

| # | Criterion | Evidence now | Required change | Proving test |
|---|---|---|---|---|
| 3.1 | UNKNOWN persisted durably with reconciliation evidence | **DONE** — AgentRuntime and GitHub both use a distinct recovery transaction after ambiguous dispatch/reporting. GitHub atomically rolls back partial terminal reporting before marking both execution and gateway ledger `unknown`; neither path redispatches. | `AgentRuntime._persist_unknown`; gateway migration 022 and `GitHubGateway._persist_unknown` | runtime governance regressions plus GitHub timeout and injected terminal-ledger-failure regressions |
| 3.2 | Leases/heartbeats cover executions and GitHub work, with fencing | **DONE** — migration 025 adds durable general-execution owners, expiries, heartbeats, absolute deadlines, and monotonic fencing tokens. AgentRuntime and GitHub dispatch claim before start and use fenced terminal CAS; expired `authorized` ownership may be replaced, while `executing` work is never reclaimed. Authenticated HTTP claim/heartbeat endpoints enforce action ownership and the SDK propagates the server-issued reference. File-backed AgentRuntime and GitHub provider calls now automatically renew both execution and outer-ledger ownership on thread-owned connections, stop renewal before terminal persistence, and quarantine forced fencing as `unknown`. | retain production monitoring for heartbeat failures; external SDK workers must call the exposed heartbeat operation while their out-of-process work is active | `tests/test_execution_leases.py`, `tests/test_execution_heartbeat.py`, `tests/test_github_gateway_heartbeat.py`, `tests/test_executions_route.py`, `tests/sdk/test_integration_executions.py` |
| 3.3 | Reconciliation truthful and effective | **DONE (working tree)** — truthfulness and schema gating are retained: heartbeat state is owned by atomic migration 020; constructor and `--health` perform no schema writes before the schema gate. The separate scheduled reconciler now selects only correctly tenant/project/action/execution-linked GitHub UNKNOWN rows and invokes the concrete server-owned verifier's allowlisted fixed GETs in bounded batches. Conclusive evidence atomically finalizes execution plus gateway ledger; inconclusive reads and provider errors stamp a safe attempt and observe retry backoff without redispatch. Provider-read failures fail the sweep health signal. The containment role owns only provider egress and the scoped GitHub secret, with no broker network, workspace, inbound port, operator credential, or mutation gateway. | retain production monitoring and expand concrete verifiers when new remote mutation types are added | `tests/test_reconcile.py`; `tests/test_github_recovery_verifier.py`; production crash-recovery test |
| 3.4 | Authenticated operator APIs for UNKNOWN/stuck work | **DONE for repository-owned ledgers** — unified and GitHub gateway work have list/filter, inspect, conservative no-redispatch reconcile, fresh server-owned evidence observation, and atomic evidence resolution APIs. Every call requires both a named operator credential and the owning agent credential, is exact-project scoped, and is audited; shared legacy credentials are refused. External GitHub repository scope and canonical lifecycle project UUID linkage are validated as distinct namespaces. Agent execution routes cannot self-reconcile. Terminal resolution requires attestation by the server-owned verifier; missing or rejected verification fails closed without changing state. | operation-specific remote evidence resolvers remain under 3.3/3.5, not access control | `tests/test_recovery_routes.py`, `tests/sdk/test_operator_client.py`, production crash-recovery test |
| 3.5 | GitHub external evidence across all four crash windows | **PARTIAL** — migration 022 persists safe, operation-specific desired-state evidence and provider correlation for ambiguous outcomes. The concrete verifier uses fresh GET state and rejects stale/mismatched/operator-only evidence; raw authored values are represented by SHA-256 digests. Create PR requires a verified-empty preflight and one exact desired-state match. Workflow dispatch requires a remotely verified correlation contract and can attribute a run even when the mutation response is lost. | finish the complete production crash-window matrix | `tests/test_github_gateway_runtime.py`, `tests/test_github_recovery_verifier.py`, concrete `/resolve` no-redispatch regression in `tests/test_recovery_routes.py` |

---

## Verified this pass

```
tests/test_approval_policy_binding.py    9 passed   (new)
tests/test_txn_ownership.py              9 passed   (new)
tests/test_reconcile.py                 27 passed   (+4 new)
tests/test_approval_authorization.py    29 passed
outer-idempotency/runtime/facade group 143 passed
complete guarded-mutation adversarial matrix 45 passed
operation ledger + reconciler           87 passed
operator/recovery focused              195 passed
scoped GitHub recovery/migration/audit 173 passed
GitHub verifier/recovery/migration/audit 226 passed
all CLI suites                           91 passed
ledger / substrate / txn / policy /
  reconcile, combined                  124 passed
python -m pylint src/                   10.00/10, exit 0
full suite (clean run)                   1 failed, 2937 passed,
                                         13 skipped, 3 deselected, 5m53s
full suite (after the fix)               0 failed, 2938 passed,
                                         13 skipped, 3 deselected, 4m39s
full CI-equivalent suite after matrix    3237 passed, 5 skipped,
                                         13 deselected, 89.33% coverage
Gate 4 session/run lifecycle regression 252 passed
python -m pylint src/                   10.00/10, exit 0
```

The single full-suite failure was `test_consumption_is_a_single_use_compare_and_swap`
calling `consume_approval_for_execution` without `active_policy_version` — a
direct and intended consequence of making that argument mandatory. The test now
passes the decision's real recorded policy version, because a deliberately wrong
one would fail earlier on policy binding and prove nothing about the CAS.

## Suite runtime — investigated and explained

A full-suite run early in this session took **5 h 43 m** (2 failed, 2914
passed), both failures `subprocess.TimeoutExpired` on `git push -q origin main`
after 120 s.

Resolved. The same suite, run with nothing else executing concurrently,
completed in **5 m 53 s** — a 58× difference on identical code. The first run
was launched in the background while focused pytest invocations ran in the
foreground; multiple pytest processes, each spawning git subprocesses against
the same working tree on Windows, starved each other badly enough that git
exceeded the 120 s subprocess timeout.

So the two failures were contention, not defects: `tests/test_guarded_git_executor.py`
passes 8/8 in 40 s standalone, and both named tests pass in the clean full run.

**Operational conclusion, worth keeping:** do not run this suite concurrently
with another pytest process. The 120 s timeout in `tests/subprocess_support.py`
is what turned starvation into a visible failure rather than an unbounded hang,
which is the behaviour we want.
