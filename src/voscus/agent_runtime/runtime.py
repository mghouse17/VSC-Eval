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

from voscus.capabilities import ActorIdentity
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
            approval = self._waiter.wait(
                approval_id, timeout=self._approval_timeout,
                poll_interval=self._approval_poll_interval,
            )
            approver = ActorIdentity(
                actor_type="human", actor_id=approval.reviewer or "approver"
            )
            capability = connector.issue_approver_capability(
                assessment, evaluation, action_id=action_id,
                decision_id=decision_id, approver=approver,
            )
        else:  # ALLOW / WARN
            capability = connector.issue_engine_capability(
                assessment, evaluation, action_id=action_id, decision_id=decision_id
            )
        capability_id, operation_id = connector.capability_ids(capability)

        # --- report started (create → authorize → start) before executing ---
        execution = self._executions.create_execution_checked(
            action_id=action_id, decision_id=decision_id, approval_id=approval_id,
            executor_type=_EXECUTOR_TYPE, executor_id=self._executor_id,
            request_id=request_id, session_id=context.session_id, run_id=context.run_id,
            metadata={"connector": connector.name, "capability_id": capability_id,
                      "operation_id": operation_id},
            actor=actor.actor_id,
        ).execution
        execution_id = execution.execution_id
        self._executions.authorize_execution(execution_id, actor=actor.actor_id,
                                              request_id=request_id)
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
