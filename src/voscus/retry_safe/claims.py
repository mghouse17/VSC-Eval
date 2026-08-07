"""Database-only claim operations.

Everything here is reachable from a retried transaction attempt, so it obeys the
retry-safe rules mechanically enforced by ``scripts/retry_call_graph.py``:

* no external side effect of any kind — no HTTP, provider client, subprocess,
  filesystem mutation, thread, credential, or executor dispatch;
* no transaction management. The retry loop owns the transaction; an attempt
  that opened, committed or rolled back its own would remove exactly the
  property that makes retrying sound;
* no function-local imports. A function-local import is executable code that
  runs on every attempt, which is how a credential read reached the old retry
  loop in the first place;
* only the connection proven at the public boundary is used.
"""

from __future__ import annotations

import sqlite3

from voscus.approvals.authorization import consume_approval_for_execution
from voscus.db.execution_service import ExecutionService
from voscus.db.store import append_audit_event
from voscus.domain_model.enums import ExecutionStatus
from voscus.retry_safe.errors import ExecutionReplayConflictError
from voscus.retry_safe.models import (
    ApprovalClaim,
    ApprovalClaimRequest,
    ExecutionClaim,
    ExecutionClaimRequest,
)

__all__ = ["claim_execution"]


def claim_execution(
    conn: sqlite3.Connection, request: ExecutionClaimRequest
) -> ExecutionClaim:
    """Create and authorize one execution row, or replay an existing claim.

    The single scalar-only claim primitive. Both the ordinary (non-retried) path
    and the retried approval path go through it, so their metadata, replay
    handling and authorization ordering cannot drift apart.
    """
    if type(request) is not ExecutionClaimRequest:  # pylint: disable=unidiomatic-typecheck
        raise TypeError("claim_execution requires an exact ExecutionClaimRequest")
    executions = ExecutionService(conn)
    created = executions.create_execution_checked(
        action_id=request.action_id,
        decision_id=request.decision_id,
        approval_id=request.approval_id,
        executor_type=request.executor_type,
        executor_id=request.executor_id,
        request_id=request.request_id,
        session_id=request.session_id,
        run_id=request.run_id,
        project_id=request.project_id,
        idempotency_key=request.operation_key,
        metadata={
            "connector": request.connector_name,
            "capability_id": request.capability_id,
            "operation_id": request.operation_id,
        },
        actor=request.actor_id,
    )
    execution = created.execution
    if not created.replayed:
        executions.authorize_execution(
            execution.execution_id,
            actor=request.actor_id,
            request_id=request.request_id,
        )
    elif execution.status is not ExecutionStatus.AUTHORIZED:
        raise ExecutionReplayConflictError(
            f"execution replay is already {execution.status.value}"
        )
    return ExecutionClaim(
        execution_id=execution.execution_id, replayed=created.replayed
    )


def _approval_claim_attempt(
    conn: sqlite3.Connection, request: ApprovalClaimRequest
) -> ApprovalClaim:
    """One attempt at the atomic approval-consuming execution claim.

    ORDER IS LOAD-BEARING, and not the intuitive one:

        create execution -> authorize execution -> consume approval -> audit

    Consumption is last because ``escalations.authorization_execution_id`` has a
    foreign key to ``executions``: the row must exist before consumption can name
    it. The caller's transaction makes all four atomic, so an approval is never
    spent without an execution and never re-spendable after one.

    Retrying this is safe precisely because it is all-or-nothing: a contended
    attempt rolls back completely, and the single-use consumption CAS means a
    second attempt either claims cleanly or fails loudly.
    """
    claim = claim_execution(conn, request.execution)
    consumed = consume_approval_for_execution(
        conn,
        approval_id=request.execution.approval_id,
        decision_id=request.execution.decision_id,
        action_id=request.execution.action_id,
        capability_id=request.execution.capability_id,
        execution_id=claim.execution_id,
        active_policy_version=request.active_policy_version,
    )
    append_audit_event(
        conn,
        event_type="approval_authorization_consumed",
        actor_type="system",
        actor_id=request.execution.executor_id,
        action_id=request.execution.action_id,
        decision_id=request.execution.decision_id,
        escalation_id=request.execution.approval_id,
        execution_id=claim.execution_id,
        metadata={"audit_schema_version": "1.0", **consumed.audit_summary()},
    )
    return ApprovalClaim(execution_id=claim.execution_id, consumed=consumed)
