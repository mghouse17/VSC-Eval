# Gates 1–3 remediation checklist

Live working document. Authoritative criteria:
`reports/phase-1-full-codebase-audit-2026-07-31.md` — the
`## Required remediation sequence` block (Gate 0 through Gate 5). The pointer
here previously cited lines 607–632, which the 2026-08-01/08-02 reassessment
prose pushed down; the gate list now begins at line 956.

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
| 2.6 | Busy-retry safety beyond shallow AST | **DONE — the guarantee is both structural and transitive-static.** *Structural:* the arbitrary-callback API is gone. `voscus/db/busy_retry.py` is deleted and `run_db_only_with_retry(operation: Callable[[], T])` with it; retry is now reachable only through the closed, named operation set in `src/voscus/retry_safe/`. The loop is operation specific — its single forward edge is a canonical module-level function, so no callable parameter exists anywhere in the retry path. The loop **owns the transaction** (`try/except/else`), so a busy error during commit is retried while a *confirmed* commit is structurally outside the catching region and can never be replayed; the attempt is statically forbidden from managing a transaction or creating a connection. Requests are `frozen=True, slots=True` with `__post_init__` checking every field by `type(v) is …` (not `isinstance`, so `bool`-as-`int` and subclasses both fail), rejecting callables and unbounded strings, and the operation enforces `type(request) is …` so a subclass cannot substitute behaviour. The `sqlite3.Connection` is the single trusted behaviour-bearing input, checked exactly at the boundary. Retry now **refuses to run inside a transaction it does not own** — previously, nesting silently removed the rollback between attempts (`txn.py:67-69`), an unenforced precondition. `RetryPolicy` is built at the composition boundary and injected with no default, which also removed a real defect: the old loop did a function-local `from voscus.config import Config` *inside* the retried function, so a cold first attempt executed `_secret_from_env` and could read a secret file. *Transitive-static:* `scripts/retry_call_graph.py` discovers loops by reverse graph (busy markers, `except sqlite3.OperationalError`, and broad handlers nested in a loop are all confined to the canonical module, so a hand-written loop elsewhere fails) and walks **two** graphs — the full operation graph rooted at the loop, because `_is_busy_error`, `_backoff_delay_seconds` and `_sleep` run on every retry, and the strict attempt graph rooted at the transaction body. It fails closed on unknown or dynamic calls, rejects every `Import`/`ImportFrom` reachable from a root, binds sinks to canonical `(module, qualname)` pairs so renaming cannot evade them, resolves receivers by **proven origin** rather than by spelling (an annotation never establishes the connection; reassignment and `typing.cast` both invalidate it), and reports the deterministic root→sink path. Audited leaves are exactly two: `_sleep → time.sleep`, and `unit_of_work` **on the proven connection only** — a second connection is rejected, because there `unit_of_work` opens and commits an independent transaction the loop cannot roll back. | — | `tests/test_retry_call_graph.py` (**31 passed**): the repository assertion plus 22 adversarial graphs — 7 accepted, 15 rejected each for its own stated reason, including wrapper→HTTP, alias→Git executor, method→filesystem, callback parameter, `getattr` dispatch, recursion reaching a sink (with the full path), an unlisted module, a function-local import, a look-alike local named `conn`, a reassigned connection, `typing.cast`, attempt-managed transactions, `conn.commit()`, `unit_of_work` on a second connection, and a **loop-support helper** reaching a sink. `tests/test_retry_runtime_semantics.py` (**8 passed**) proves the runtime contract against a real competing writer with a deliberately short `busy_timeout`: busy-before-commit retries and commits exactly once (one execution, one consumption), exhaustion commits nothing and preserves `__cause__`, a committed claim is never replayed, a non-busy `OperationalError` is not retried, retry inside an owned transaction is refused, and the request/connection type guards hold. |

## Gate 3 — Unknown outcomes and recovery

| # | Criterion | Evidence now | Required change | Proving test |
|---|---|---|---|---|
| 3.1 | UNKNOWN persisted durably with reconciliation evidence | **DONE** — AgentRuntime and GitHub both use a distinct recovery transaction after ambiguous dispatch/reporting. GitHub atomically rolls back partial terminal reporting before marking both execution and gateway ledger `unknown`; neither path redispatches. | `AgentRuntime._persist_unknown`; gateway migration 022 and `GitHubGateway._persist_unknown` | runtime governance regressions plus GitHub timeout and injected terminal-ledger-failure regressions |
| 3.2 | Leases/heartbeats cover executions and GitHub work, with fencing | **DONE** — migration 025 adds durable general-execution owners, expiries, heartbeats, absolute deadlines, and monotonic fencing tokens. AgentRuntime and GitHub dispatch claim before start and use fenced terminal CAS; expired `authorized` ownership may be replaced, while `executing` work is never reclaimed. Authenticated HTTP claim/heartbeat endpoints enforce action ownership and the SDK propagates the server-issued reference. File-backed AgentRuntime and GitHub provider calls now automatically renew both execution and outer-ledger ownership on thread-owned connections, stop renewal before terminal persistence, and quarantine forced fencing as `unknown`. | retain production monitoring for heartbeat failures; external SDK workers must call the exposed heartbeat operation while their out-of-process work is active | `tests/test_execution_leases.py`, `tests/test_execution_heartbeat.py`, `tests/test_github_gateway_heartbeat.py`, `tests/test_executions_route.py`, `tests/sdk/test_integration_executions.py` |
| 3.3 | Reconciliation truthful and effective | **DONE — restored 2026-08-05 after a same-day downgrade.** Heartbeat state is owned by atomic migration 020; constructor and `--health` perform no schema writes before the schema gate; the scheduled reconciler invokes the concrete server-owned verifier's allowlisted fixed GETs in bounded batches; conclusive evidence atomically finalizes execution plus gateway ledger; inconclusive reads and provider errors stamp a safe attempt and observe retry backoff without redispatch; provider-read failures fail the sweep health signal; the containment role owns only provider egress and the scoped GitHub secret. **The gap that caused the downgrade is closed.** Building the crash-window matrix over the real HTTP path showed the sweep could never select project-scoped or lifecycle-linked work: `due_candidates` compared `github_gateway_requests.project_id` — a project **scope string** — against `executions.project_id`/`actions.project_id`, which hold a canonical **lifecycle project UUID**, so a candidate existed only when the request carried no `X-Voscus-Project-ID` header **and** no session/run. Selection is now an explicit compatible-namespace invariant: scope is compared only to scope, lifecycle UUID only to UUID, joined through the `api_project_scopes` bridge (migration 026) that `SessionRunLifecycleService._project_id` already writes on the real request path. **No schema migration was needed** — the existing schema already models the relationship. The project test is two explicit branches rather than a null-safe disjunction, because `NULL IS NULL` is true in SQLite and a bare `IS` would admit an execution with a populated session but no project. No linkage check was deleted and several were added: cross-project exclusion is now enforced for the first time (both operands are finally UUIDs); the referenced session and run must exist and agree with the execution's project and the caller's principal and scope (`owner_agent_id`/`project_scope` compared with `=`, so pre-026 rows fail closed); and the action's own project, session and run must match the execution's, which nothing previously required. Two deliberate fail-closed narrowings, both tested: rows migrated across `024_github_gateway_scope.sql` — whose scope column was backfilled from the UUID namespace — lose *automatic* eligibility but remain listable, inspectable and resolvable by an operator supplying that UUID as the scope; and pre-026 lifecycle rows with NULL ownership columns are excluded rather than matched. | — | `tests/test_github_crash_window_contract.py` (**52 passed**): the scoped row is built by a real authenticated SDK call through the real gateway with a real session and run, then resolved by a real `Reconciler.run_once()` on a separate caller-thread connection — GET-only bounded reads, atomic execution + ledger finalization, `safe_result_json` still absent, exactly one provider mutation, `system`/`voscus-reconciler` audit with `reconciliation_mode=automatic` and `project_scope` recorded as the scope. 18 negative-isolation cases each mutate exactly **one** column of that same real row — unbridged scope, cross-project, project NULL while session/run are set, action project/session/run disagreement in both NULL directions, action principal, mislinked action, session project/owner/scope, run session/owner/scope, non-UNKNOWN execution — plus retry-interval backoff, a field-for-field `LedgerRow` comparison against `idempotency.load` pinning the positional SELECT order, and a no-fan-out assertion across the three `LEFT JOIN`s. `tests/test_reconcile.py` (**34 passed**) retains the unscoped configuration unchanged. |
| 3.4 | Authenticated operator APIs for UNKNOWN/stuck work | **DONE — one same-day defect found and fixed 2026-08-05.** Unified and GitHub gateway work have list/filter, inspect, conservative no-redispatch reconcile, fresh server-owned evidence observation, and atomic evidence resolution APIs. Every call requires both a named operator credential and the owning agent credential, is exact-project scoped, and is audited; shared legacy credentials are refused. External GitHub repository scope and canonical lifecycle project UUID linkage are validated as distinct namespaces. Agent execution routes cannot self-reconcile. Terminal resolution requires attestation by the server-owned verifier; missing or rejected verification fails closed without changing state. **The correction:** the previous DONE claim of exact-project scoping was false for scoped *unified* work. `_candidate` carried the same cross-namespace comparison as 3.3's `due_candidates`, and the failure mode was asymmetric — `GET /recovery/operations` never calls `_candidate`, so it **listed** scoped unified UNKNOWN rows while inspect and resolve returned 404. Combined with 3.3 that made such work unresolvable through the API entirely. `_candidate` now applies the same bridge and the same two-branch invariant, plus the action↔execution project/session/run agreement it never had and session/run ownership validation. `_github_candidate` was already correct (UUID to UUID) and is unchanged. | the invariant is now expressed twice — SQL in `due_candidates`, Python in `_candidate` — deliberately unshared because they run in different transaction and trust contexts; they must be changed together | `tests/test_recovery_routes.py` (**38 passed**), including scoped inspect + resolve through the real routes with session, run and bridge row written by `SessionRunLifecycleService`; 11 single-column negatives; cross-principal and cross-scope isolation; and `test_legacy_uuid_valued_scope_remains_operator_recoverable`, which proves the 3.3 legacy narrowing is safe by listing and inspecting a UUID-scoped row as an operator. `tests/sdk/test_operator_client.py`, production crash-recovery test |
| 3.5 | GitHub external evidence across all four crash windows | **PARTIAL — attribution now sound; automatic resolution deliberately narrow.** The 28-cell matrix (7 gateway mutations x 4 crash windows) is green, driving the real Flask application over loopback with the real `voscus_sdk` client and a file-backed provider, with real `os._exit(137)` process death, a lost post-mutation response, a SQLite trigger rejecting only the final `status='succeeded'` ledger write, and a committed 2xx discarded before the caller sees it. **The two named attribution gaps are closed, and closing them showed the problem was wider than the two operations.** A final-state match is not attribution: if nothing in the observed object could only have come from this request, equivalent state produced by anyone else is indistinguishable from success. Evidence now carries an explicit `attribution` class — `operation_correlated` (a server-owned unguessable token minted before dispatch is present in the observed object), `preflight_transition` (the pre-state was observed and the post-state differs as intended, which proves a change across this operation's window but not who caused it), `final_state_only`, and `effect_absent` — and **automatic recovery resolves only `operation_correlated`**. `update_repository_content` earns that class: a `vc_`+64-hex correlation is minted before dispatch, appended to the commit message as a governed `Voscus-Operation-Id` trailer, and recovery then proves seven things about one commit. **Search and proof are separate reads, because GitHub separates them:** a list-commits response carries the sha, commit metadata and parents but **no `files`**, so the listing may only locate a candidate by its trailer; that candidate is then hydrated through `GET /commits/{sha}`, the detail's `sha` must equal the candidate's, and every structural and content check runs against the detail. The seven: the provider answered about the commit asked for, exactly one parent, the trailer, the caller's own canonical message underneath it, **exactly one changed file whose `filename` is the requested path**, the parent's blob against the persisted `expected_sha`, and the resulting digest. Three GETs on the direct path, four when the history is searched. Failing closed on a truncated listing, on zero or multiple correlated candidates, and on a detail lookup that is missing, malformed, or about a different commit — where the direct path does **not** fall back to searching, because a provider answering about the wrong commit is one whose answers cannot be trusted. The exact-one-file rule is a structural invariant of the Contents API rather than a size heuristic, and needs no truncation check: GitHub caps `files` at 300 and a one-file commit is never truncated. `update_pull_request` cannot earn it: `PATCH /pulls/{n}` has no carrier for a server-owned token except the caller's own title and body, the timeline emits no event at all for a body edit, and the events it does emit carry the credential's actor rather than this operation's. It is head-bound (the preflight head SHA must be present, well-shaped, unchanged before dispatch, and still matching at recovery — never degrading to field-only matching) and classified `final_state_only`. Applying the same test to the rest showed create-PR, merge and delete-branch prove only a transition, and create-release only a final state — so **automatic success resolution now exists for two of seven operations, and ten of the 28 cells assert that the sweep correctly refused to attribute an outcome.** Each refusal stamps `verification=insufficient_attribution` with its true class, so monitoring can tell a permanent correct refusal from a provider outage. A named operator may still accept any non-correlated observation; the descriptor gained a fifth field carrying the class, and reattestation compares every stable field, so a descriptor issued for `final_state_only` cannot be resubmitted as `operation_correlated`. The commit message now binds operation identity (its canonical digest is in the ledger and request fingerprints; the random correlation deliberately is not). Canonicalization removes trailing whitespace-only **lines** and never edits the final retained line, so `"fix"` and `"fix "` are two requests and reusing one key across them conflicts rather than replaying; the same line-based rule is what `strip_correlation_trailer` uses to verify invertibility, so the two directions cannot drift. `TEST_CONTRACT_VERSION` bumped to `-2`. **Why this row stays PARTIAL:** pull-request metadata attribution is impossible on the supported GitHub API, so the conservative UNKNOWN behaviour is defined and enforced rather than claimed as DONE; and the separate external gap is untouched — no green Actions artifact and no disposable-repository run exist for this contract. | trailers in created PR bodies and merge commit messages would upgrade those two operations to `operation_correlated`; both are viable and both add a governed content transformation of their own | `tests/test_github_crash_window_matrix.py` (**28 cells**), `tests/test_github_content_attribution.py` (**42**: the correlated-commit proof plus one negative per leg — uncorrelated commit with identical bytes, wrong correlation, wrong caller message, eight exact-one-file shapes, a detail lookup that is missing / about another commit / without a sha, a list item whose misleading `files` cannot substitute for it, the direct path refusing to fall back, parent mismatch, create-over-existing, wrong result digest, zero/two matches, full-page listing, four malformed list candidates that are never hydrated, five malformed details, six incomplete desired states that read nothing at all), `tests/test_github_correlation_trailer.py` (**46**: invertible round trips over every newline shape including final-line spaces and tabs, final-line whitespace reaching the ledger fingerprint, case-insensitive reservation, lookalikes, duplicate trailers, byte-bounded length), `tests/test_github_crash_window_contract.py` (**55**, including a regression that the harness's list and detail commit responses really do have different shapes — a fake answering more generously than GitHub had turned this exact production defect green), `tests/test_github_recovery_verifier.py` (**18**), `tests/test_reconcile.py` (**35**), `tests/test_recovery_routes.py` (**38**), `tests/test_github_gateway_runtime.py` (**19**, including key reuse across a whitespace-differing message) |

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

## Busy-retry safety — Gate 2.6 (2026-08-05)

```
tests/test_retry_call_graph.py           31 passed  (new)
tests/test_retry_runtime_semantics.py     8 passed  (new)
tests/test_sqlite_substrate.py            9 passed  (3 guards retired)
```

**Retry root inventory.** There is exactly one, and there was exactly one
before: the atomic approval-consuming execution claim. It is idempotent because
it is all-or-nothing — create execution → authorize → consume approval → audit,
in one transaction the loop owns — so a contended attempt rolls back completely
and the single-use consumption CAS means a second attempt either claims cleanly
or fails loudly. Nothing else in `src/` or `scripts/` may drive the loop, and the
verifier proves it.

**Enforced retry-safe boundary.** Traversal is limited to an explicit per-module
allowlist (`voscus.retry_safe.*`, `voscus.approvals.authorization`, and the
database-only members of `voscus.db` and `voscus.domain_model`). Deliberately
*not* the `voscus.db` package: `lease_heartbeat` spawns a thread and
`migration_runner` mutates the filesystem, so a package-level rule would be
false. Sinks are checked at function granularity, which is why
`voscus.db.store.append_audit_event` is reachable while
`voscus.db.store.initialize_db` is not.

**Two residual limitations, named rather than hidden.**

1. The guarantee is **call**-reachability, not import-reachability, outside the
   retried region. Every `Import`/`ImportFrom` *inside* the region is rejected
   (the rule that closes the `voscus.config` credential edge for good), but a
   module-scope import of an already-allowlisted module is trusted.
2. **Transaction scopes outside retry roots are unverified.** The same engine
   could check that no external effect is held inside any of the 67
   `owned_transaction`/`unit_of_work` bodies across 10 modules; that was scoped
   out of this gate deliberately, and remains open.

## GitHub crash-window matrix (2026-08-05)

```
tests/test_github_crash_window_matrix.py     28 passed  (new, 7 x 4)
tests/test_github_crash_window_contract.py   29 passed  (new)
tests/test_release_evidence_manifest.py      17 passed  (+8)
```

**Locally production-shaped.** All 28 cells run against the real Flask
application served by `werkzeug.serving.make_server` on a loopback port, driven
by the real `voscus_sdk` client, with a *file-backed* stateful GitHub stand-in
whose state and call log survive a process death. The pre-dispatch window kills
a real OS process (`os._exit(137)`) from inside a preflight GET, so no `except`,
`finally`, or `atexit` handler runs. That distinction is load bearing: every
exception that escapes `GitHubGateway.execute` — `ApprovalPendingError`
included — is caught by the outer handler at `github_gateway/service.py:298`,
which calls `idempotency.release(...)`. An in-process raise therefore proves
handled cleanup, never a stranded lease, and two earlier designs for this matrix
were rejected for exactly that reason.

**Not externally demonstrated.** No green CI artifact exists for the expanded
contract. The `phase1-release-evidence` job now runs the matrix under
`-o xfail_strict=true` and the manifest refuses the artifact unless all 28 named
cells are present and green, but that job has not been executed on Actions, and
branch protection has not been configured to require it. Nothing here has been
run against a real disposable GitHub repository. The Gate 5 external release
gate remains **NOT MET**.

**Release-evidence contract.** `scripts/release_evidence_manifest.py` gains a
`github_crash_matrix` section (28 cells, stable operation and window
identifiers) and a `contract` block binding the manifest to
`TEST_CONTRACT_VERSION` plus the SHA-256 of the matrix module, its harness, and
the child-process server — hashing only the parametrized module would advertise
a binding it does not have, since nearly all the behaviour lives in the harness.
The three sections now share one `_validate_case_reports` helper, which
additionally rejects duplicate case names (the previous `set` hid them) and any
`testcase` carrying a `skipped`/`failure`/`error` child. That hardening applies
to the existing six-case and 45-cell contracts too; it is a deliberate
tightening, and no green artifact becomes invalid, because a green run has no
duplicates or skips by definition. A non-strict XPASS is indistinguishable from
a pass in JUnit and cannot be caught by any manifest, which is why the matrix
runs under `xfail_strict` and an AST check forbids skip/xfail marks in the
matrix module *and* its harness.

**One non-reproducible failure, reported not hidden.** Across eight full matrix
runs, two runs failed one cell each. The second was diagnosed:
`ChildServer.start` allowed a spawned server 60s to import the application,
migrate, and bind a port, and on a loaded machine that was exceeded — the same
run took 1856s wall clock against 67s for the run before it, matching the
concurrency starvation documented below. The budget is now 300s and a startup
failure reports itself as a startup failure rather than as a crash-window
result. The first failure
(`[lost_caller_response-github.update_pull_request]`) was never reproduced in
six subsequent clean runs and its message was not captured; it is recorded here
as unexplained rather than dismissed. The manifest correctly refused the
artifact from that run, which is the fail-closed contract working on real
evidence.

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
