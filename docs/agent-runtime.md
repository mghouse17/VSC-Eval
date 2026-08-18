# Agent Runtime

`voscus.agent_runtime` is an optional, **in-process** coordinator that wires the
shipped `guarded_files` and `guarded_shell` connectors into a single governed
execution loop. For every guarded operation an agent performs it:

1. runs the connector's side-effect-free **preflight**,
2. **evaluates and persists** the decision before any side effect,
3. **respects** the decision — `ALLOW`/`WARN` execute automatically, `ESCALATE`
   pauses and waits for a human approval, `BLOCK` aborts,
4. **reports** the execution through the existing `ExecutionService` lifecycle
   (`create → authorize → start → complete/fail/timed_out/unknown`), and
5. links **decision → approval → execution → connector result** in the shared,
   tamper-evident, hash-chained audit trail.

It reuses **all** Phase 0–2 infrastructure and introduces **no** second decision
engine, approval system, execution engine, or audit pipeline. It is server-side
and therefore never imports `voscus_sdk`; it mirrors the SDK's execution/approval
*vocabulary* using the server-side `ExecutionStatus`/`ApprovalStatus` enums.

## Ownership boundary

The runtime is an orchestration layer only. It never evaluates policy, computes
risk, derives trusted observations, mints or validates capabilities, or performs
the privileged operation itself — those responsibilities remain entirely within
each guarded connector. In particular **capability issuance belongs to the
connector**: the runtime *requests* a capability from the connector adapter, which
mints it exactly as its facade would (same shared `CapabilityRegistry`, policy
digest, and TTL). The runtime holds no capability registry of its own.

## Components

| Module | Responsibility |
| --- | --- |
| `runtime.py` — `AgentRuntime` | The single governed path: persist decision → respect it → report execution, with exception-safe reporting. |
| `connectors.py` — `RuntimeConnector`, `FilesystemRuntimeConnector`, `ShellRuntimeConnector` | Connector-agnostic protocol + two adapters over the shipped connectors. Each adapter **owns capability issuance**. |
| `approval_waiter.py` — `ApprovalWaiter` | Bounded, monotonic in-process waiter over the persisted approval (the SDK's Option-B contract, reimplemented server-side). |
| `models.py` — `RuntimeContext`, `AgentActionResult` | Correlation input + the linked result carrying the full id set. |
| `errors.py` — `AgentRuntimeError` + subclasses | Typed failure surface with stable `code` strings. |

## The governed run sequence

`AgentRuntime.execute(connector, request, context) -> AgentActionResult`:

1. `assessment = connector.assess(request, actor)` — side-effect-free preflight. A
   structural rejection raises the connector's own typed error **before** any
   decision or side effect (there is no side effect to audit).
2. `action, evaluation = connector.build_and_evaluate(assessment)` — builds the
   canonical `Action` + `ConnectorObservation` and evaluates it against the
   connector's **own** policy.
3. `action_id, decision_id, escalation_id = DatabaseService.persist_evaluation(...)`
   — one atomic, audited Decision (plus an escalation row for `ESCALATE`).
4. Branch on the decision:
   - **BLOCK** → raise `ExecutionBlockedError`; no execution is ever created.
   - **ESCALATE** → `ApprovalWaiter.wait(escalation_id)`. Approved → the connector
     mints an **approver** capability; rejected/expired/cancelled → the matching
     typed error; client deadline → `ExecutionTimedOutError`.
   - **ALLOW/WARN** → the connector mints an **engine** capability (no approval).
5. **Report started** — `create_execution_checked → authorize_execution →
   start_execution`. Authorization loads the persisted Decision/Approval and
   exercises the real authorization chain (an `ALLOW`/`WARN` execution must carry
   **no** approval; an `ESCALATE` execution must present an approved, unexpired
   one). If any of these fail *before* the connector executes, the operation never
   runs.
6. **Execute + report terminal** — `connector.execute(...)` performs the
   operation. The connector's outcome is mapped to a terminal `ExecutionStatus`
   and reported (`complete_execution` / `fail_execution` /
   `mark_execution_timed_out` / `mark_execution_unknown`).
7. Return an `AgentActionResult` carrying **all** ids (request, action, decision,
   approval, execution, capability), the decision, warnings, the execution status,
   and the connector result.

No execution bypasses this path: `ALLOW`, `WARN`, and `ESCALATE` all report
*started* before the connector executes.

## Approval mechanism

`ESCALATE` decisions persist an escalation row whose `escalation_id` **is** the
`Approval.approval_id`. `ApprovalWaiter` polls that row with a bounded, monotonic
loop (injectable `clock`/`sleep`; `timeout`/`poll_interval` must be positive and
finite; the first read happens before any sleep and the loop never sleeps past the
deadline):

- **APPROVED** → returns the approval; the runtime then mints the approver
  capability and continues.
- **REJECTED / EXPIRED / CANCELLED** → raises `ExecutionRejectedError` /
  `ExecutionExpiredError` / `ExecutionCancelledError` (no execution is created).
- **deadline reached** → `ExecutionTimedOutError` (distinct from a server-side
  `EXPIRED`).

Operators resolve the approval out of band with the shipped CLI —
`voscus approvals list`, then `voscus approvals approve|reject <id>` — which is the
same `resolve_approval` call the demo performs inline.

## Decision ↔ execution linkage and audit traversal

Every stage writes into the one shared, hash-chained audit log:

- `persist_evaluation` → `action_recorded`, `decision_recorded`,
  `escalation_created` (action / decision / escalation ids),
- `ExecutionService` → `execution_recorded`, `execution_transitioned`
  (action/decision/approval/execution ids), with `metadata.capability_id`,
  `metadata.operation_id`, and `metadata.connector`,
- the connector → `guarded_fs_executed` / `guarded_shell_executed`
  (`capability_id`).

So a reader can traverse **decision → escalation/approval → execution → connector
result** by shared ids, and `verify_audit_chain` confirms the whole interleaved
chain is intact. No new event types or audit tables were added; escalation
resolution and reconciliation reuse the existing `escalation_resolved` and
`execution_reconciliation_attempted` events.

## Exception-safe reporting and reconciliation

The execution outcome **dominates** the reporting outcome:

- If the connector op **raises** and the terminal report *also* raises, a
  sanitized `execution_reconciliation_attempted` audit event is appended and the
  **original** operation failure is re-raised (never the reporting failure).
- If the connector op **succeeds** but the terminal report raises, the same
  reconciliation event is appended and the result is surfaced with
  `execution_status = UNKNOWN` (reconcilable) — the operation already ran, so it is
  never misreported as failed.

## Nested and concurrent operations

Nested operations (filesystem → shell → filesystem within one higher-level task)
are supported and each is a **fully independent, separately governed execution** —
its own request/action/decision/escalation/execution ids and its own single-use
capability, never shared. From an enclosing `RuntimeContext` a nested operation
inherits only **correlation** (the actor, and optionally `session_id`/`run_id`) —
never authorization. The runtime holds no per-operation state on `self`, so it is
re-entrant. (`session_id`/`run_id`, when supplied, must be UUIDs referencing
existing `sessions`/`runs` rows; the runtime does not provision them.)

## Failure vocabulary

All are subclasses of `AgentRuntimeError(ValueError)` with a stable `code`:

| Error | `code` | Meaning |
| --- | --- | --- |
| `ExecutionBlockedError` | `execution_blocked` | Decision was `BLOCK`; never executed. |
| `ExecutionRejectedError` | `execution_rejected` | Escalation approval was rejected. |
| `ExecutionExpiredError` | `execution_expired` | Escalation approval expired (server-side). |
| `ExecutionCancelledError` | `execution_cancelled` | Escalation approval was cancelled. |
| `ExecutionTimedOutError` | `execution_timed_out` | The approval wait exceeded its deadline. |

The connectors' own structural-rejection errors (workspace escape, blocked
credential read, unsupported shell behavior, single-use/stale capability
violations, …) continue to propagate unchanged.

These describe an authoritative **answer**. When Voscus cannot answer at all —
the control plane is unreachable, times out, or returns an unusable response —
the governing rules are normative in **[Outage behavior](outage-behavior.md)**:
every mutation fails closed, nothing executes locally or reaches a provider
directly, and no approved work resumes merely because connectivity returned.

## Demo

```
python examples/agent_runtime_demo.py
```

Over a temporary workspace + file-backed database it runs: a normal `README.md`
write (auto-executes), a trusted `interpreter --version` shell command
(auto-executes), a destructive recursive delete of `src/` that **escalates** and
is **rejected** by the operator (never executes; the directory is intact), and a
recursive delete of `build/` that escalates and is **approved** (executes). It
then prints the audit-event tally and confirms the hash chain is valid — showing
four persisted decisions but only three executions (the rejected delete produced a
decision and no execution).

## Limitations

- In-process only — there is no HTTP surface; a future remote deployment would use
  the SDK as its client.
- The waiter is a bounded poller over the local database; there is no push
  notification. Operators resolve approvals via the existing CLI.
- `session_id`/`run_id` correlation requires the caller to manage the
  `sessions`/`runs` hierarchy; the runtime does not create those rows.
