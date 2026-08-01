"""AgentRuntime — the single governed execution path (D2, D4, D6, M2).

For each guarded operation the runtime: runs the connector preflight; evaluates
and **persists** the decision (``persist_evaluation``); respects it (ALLOW/WARN
execute, ESCALATE waits for approval, BLOCK aborts); reports the execution through
``ExecutionService`` (create→authorize→start→terminal) **around** the
connector-owned capability + executor; and links decision → approval → execution →
result in one audit chain.

The runtime is an orchestration layer only — it never evaluates policy, derives
observations, mints or validates capabilities, or performs the operation itself
(the connector owns those). It holds no per-operation mutable state on ``self``
(all ids flow through parameters/returns), so it is re-entrant: nested and
concurrent governed operations are independent (D6).
"""

from __future__ import annotations

import sqlite3
from typing import Any, Callable
from uuid import uuid4

from voscus.approvals.authorization import (
    ConsumedApproval,
    consume_approval_for_execution,
)
from voscus.capabilities import ActorIdentity
from voscus.db.busy_retry import run_db_only_with_retry
from voscus.db.txn import owned_transaction
from voscus.db.execution_service import ExecutionService
from voscus.db.service import DatabaseService
from voscus.db.store import append_audit_event
from voscus.domain_model.enums import ExecutionStatus
from voscus.engine.types import FinalDecision
from voscus.agent_runtime.approval_waiter import ApprovalWaiter
from voscus.agent_runtime.connectors import RuntimeConnector
from voscus.agent_runtime.errors import ExecutionBlockedError
from voscus.agent_runtime.models import AgentActionResult, RuntimeContext

__all__ = ["AgentRuntime"]

_EXECUTOR_TYPE = "agent_runtime"


class _PendingCapabilityIds:
    """Stands in for a capability during the claim transaction.

    The execution row records the capability id in its metadata, but the
    capability itself must not be minted until consumption has COMMITTED — a
    capability created earlier would survive a rolled-back consumption. This
    carries the pre-generated id so ``_claim_execution`` can record it without
    a capability existing yet.
    """

    __slots__ = ("capability_id", "operation_id")

    def __init__(self, capability_id: str) -> None:
        self.capability_id = capability_id
        # The real operation id is minted with the capability. Until then the
        # execution metadata records the capability id it is bound to and marks
        # the operation id as not-yet-issued, rather than inventing one.
        self.operation_id = "pending"


class AgentRuntime:
    """Coordinates persisted decisions, approvals, execution reporting, and audit."""

    def __init__(  # pylint: disable=too-many-arguments
        self,
        db_service: DatabaseService,
        execution_service: ExecutionService,
        *,
        executor_id: str = "agent-runtime",
        approval_timeout: float = 300.0,
        approval_poll_interval: float = 2.0,
        waiter: ApprovalWaiter | None = None,
    ) -> None:
        self._db = db_service
        self._executions = execution_service
        self._conn: sqlite3.Connection = execution_service.connection
        self._executor_id = executor_id
        self._approval_timeout = approval_timeout
        self._approval_poll_interval = approval_poll_interval
        self._waiter = waiter or ApprovalWaiter(self._conn)

    def execute(  # pylint: disable=too-many-locals
        self,
        connector: RuntimeConnector,
        request: Any,
        context: RuntimeContext,
    ) -> AgentActionResult:
        """Run one guarded operation through the full governed lifecycle."""
        actor = context.actor
        request_id = f"req_{uuid4()}"

        # --- request + persist the decision (before any side effect) ---
        assessment = connector.assess(request, actor)
        action, evaluation = connector.build_and_evaluate(assessment)
        action_id, decision_id, escalation_id = self._db.persist_evaluation(
            action, evaluation, request_id
        )
        decision = evaluation.decision_result.decision

        # --- respect the decision ---
        approval_id: str | None = None
        if decision is FinalDecision.BLOCK:
            raise ExecutionBlockedError(decision="BLOCK", decision_id=decision_id)
        if decision is FinalDecision.ESCALATE:
            approval_id = escalation_id
            # Waits for a PERSISTED terminal approval. Rejected/cancelled/expired
            # raise; nothing here can manufacture an approver.
            self._waiter.wait(
                approval_id, timeout=self._approval_timeout,
                poll_interval=self._approval_poll_interval,
            )
            execution_id, capability = self._claim_with_approval(
                connector, assessment, evaluation, actor, context,
                action_id=action_id, decision_id=decision_id,
                approval_id=approval_id, request_id=request_id,
            )
        else:  # ALLOW / WARN
            capability = connector.issue_engine_capability(
                assessment, evaluation, action_id=action_id, decision_id=decision_id
            )
            execution_id = self._claim_execution(
                connector, capability, actor, context,
                action_id=action_id, decision_id=decision_id,
                approval_id=None, request_id=request_id,
            )
        capability_id, _operation_id = connector.capability_ids(capability)
        self._executions.start_execution(execution_id, actor=actor.actor_id,
                                         request_id=request_id)

        # --- execute + exception-safe reporting (M2) ---
        status = self._run_and_report(
            connector, request, capability, actor, execution_id, request_id
        )
        result = status.result
        return AgentActionResult(
            connector=connector.name, decision=decision.value, request_id=request_id,
            action_id=action_id, decision_id=decision_id, approval_id=approval_id,
            execution_id=execution_id, capability_id=capability_id,
            execution_status=status.status,
            warnings=tuple(evaluation.decision_result.reasons), connector_result=result,
        )

    def _claim_execution(  # pylint: disable=too-many-arguments
        self, connector: RuntimeConnector, capability: Any, actor: ActorIdentity,
        context: RuntimeContext, *, action_id: str, decision_id: str,
        approval_id: str | None, request_id: str,
    ) -> str:
        """Create and authorize the execution row. Returns its id."""
        capability_id, operation_id = connector.capability_ids(capability)
        execution = self._executions.create_execution_checked(
            action_id=action_id, decision_id=decision_id, approval_id=approval_id,
            executor_type=_EXECUTOR_TYPE, executor_id=self._executor_id,
            request_id=request_id, session_id=context.session_id, run_id=context.run_id,
            metadata={"connector": connector.name, "capability_id": capability_id,
                      "operation_id": operation_id},
            actor=actor.actor_id,
        ).execution
        self._executions.authorize_execution(
            execution.execution_id, actor=actor.actor_id, request_id=request_id
        )
        return execution.execution_id

    def _claim_with_approval(  # pylint: disable=too-many-arguments,too-many-locals
        self, connector: RuntimeConnector, assessment: Any, evaluation: Any,
        actor: ActorIdentity, context: RuntimeContext, *, action_id: str,
        decision_id: str, approval_id: str, request_id: str,
    ) -> tuple[str, Any]:
        """Consume the approval atomically with the execution claim (Gate 1 item 3).

        ORDER IS LOAD-BEARING, and it is not the intuitive one:

            create execution -> authorize execution -> consume approval

        Consumption is LAST because ``escalations.authorization_execution_id``
        has a foreign key to ``executions``: the execution row must exist before
        consumption can name it. All three run in ONE transaction, so an
        approval is never spent without an execution and never re-spendable
        after one.

        The capability is minted only AFTER that transaction commits, bound to a
        capability id generated up front and stamped during consumption. Minting
        earlier would leave a live capability in the registry when consumption
        rolled back.
        """
        capability_id = f"cap_{uuid4()}"
        policy_version = getattr(
            evaluation.decision_result, "policy_version", None
        )

        def _claim() -> tuple[str, ConsumedApproval]:
            with owned_transaction(self._conn):
                execution_id = self._claim_execution(
                    connector, _PendingCapabilityIds(capability_id), actor, context,
                    action_id=action_id, decision_id=decision_id,
                    approval_id=approval_id, request_id=request_id,
                )
                consumed = consume_approval_for_execution(
                    self._conn,
                    approval_id=approval_id,
                    decision_id=decision_id,
                    action_id=action_id,
                    capability_id=capability_id,
                    execution_id=execution_id,
                    active_policy_version=policy_version,
                )
                append_audit_event(
                    self._conn,
                    event_type="approval_authorization_consumed",
                    actor_type="system", actor_id=self._executor_id,
                    action_id=action_id, decision_id=decision_id,
                    escalation_id=approval_id, execution_id=execution_id,
                    metadata={"audit_schema_version": "1.0",
                              **consumed.audit_summary()},
                )
                return execution_id, consumed

        execution_id, consumed = run_db_only_with_retry(_claim)
        capability = connector.issue_approver_capability(
            assessment, evaluation, action_id=action_id,
            decision_id=decision_id, consumed_approval=consumed,
        )
        return execution_id, capability

    def _run_and_report(  # pylint: disable=too-many-arguments
        self, connector: RuntimeConnector, request: Any, capability: Any,
        actor: ActorIdentity, execution_id: str, request_id: str,
    ) -> "_Reported":
        try:
            result = connector.execute(request, capability, actor, self._conn)
        except Exception as op_exc:  # pylint: disable=broad-except
            # The op failed. Report FAILED; if reporting ALSO fails, reconcile and
            # re-raise the ORIGINAL execution failure (it dominates) (M2).
            self._safe_report(
                lambda: self._executions.fail_execution(
                    execution_id, failure_code=getattr(op_exc, "code", "connector_failed"),
                    failure_summary=type(op_exc).__name__, actor=actor.actor_id,
                    request_id=request_id,
                ),
                execution_id, "report_failed_after_op_failure",
            )
            raise
        # The op succeeded. Report the terminal status; if reporting fails, the
        # command already ran → reconcile and surface a reconcilable result.
        status = connector.outcome(result)
        try:
            self._report_terminal(execution_id, status, connector.name, actor, request_id)
        except Exception:  # pylint: disable=broad-except
            self._reconcile_audit(execution_id, "report_failed_after_op_success")
            return _Reported(ExecutionStatus.UNKNOWN, result)
        return _Reported(status, result)

    def _report_terminal(  # pylint: disable=too-many-arguments
        self, execution_id: str, status: ExecutionStatus, connector_name: str,
        actor: ActorIdentity, request_id: str,
    ) -> None:
        summary = f"{connector_name} {status.value}"
        if status is ExecutionStatus.SUCCEEDED:
            self._executions.complete_execution(
                execution_id, result_summary=summary, actor=actor.actor_id,
                request_id=request_id,
            )
        elif status is ExecutionStatus.TIMED_OUT:
            self._executions.mark_execution_timed_out(
                execution_id, actor=actor.actor_id, request_id=request_id
            )
        elif status is ExecutionStatus.UNKNOWN:
            self._executions.mark_execution_unknown(
                execution_id, actor=actor.actor_id, request_id=request_id
            )
        else:
            self._executions.fail_execution(
                execution_id, failure_code="connector_reported_failure",
                failure_summary=summary, actor=actor.actor_id, request_id=request_id,
            )

    def _safe_report(
        self, report: Callable[[], Any], execution_id: str, reason: str
    ) -> None:
        try:
            report()
        except Exception:  # pylint: disable=broad-except
            self._reconcile_audit(execution_id, reason)

    def _reconcile_audit(self, execution_id: str, reason: str) -> None:
        """Record a sanitized reconciliation event (reuses the existing type)."""
        try:
            append_audit_event(
                self._conn, event_type="execution_reconciliation_attempted",
                actor_type="system", actor_id="agent_runtime", action_id=None,
                metadata={"execution_id": execution_id, "reason": reason},
            )
            self._conn.commit()
        except sqlite3.Error:
            pass


class _Reported:
    """Internal (status, result) pair from the run/report step."""

    __slots__ = ("status", "result")

    def __init__(self, status: ExecutionStatus, result: Any) -> None:
        self.status = status
        self.result = result
