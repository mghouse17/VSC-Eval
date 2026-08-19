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

from voscus.approvals.authorization import (
    ApprovalAlreadyConsumedError,
    ApprovalAuthorizationError,
    recover_consumed_approval,
)
from voscus.db.execution_authorization import consume_and_authorize
from voscus.db.execution_service import ExecutionCreationResult, ExecutionService
from voscus.domain_model.enums import ExecutionStatus
from voscus.retry_safe.errors import ExecutionReplayConflictError
from voscus.retry_safe.models import (
    ApprovalClaim,
    ApprovalClaimRequest,
    ExecutionClaim,
    ExecutionClaimRequest,
)

__all__ = ["claim_execution"]


def _create_claim(
    conn: sqlite3.Connection, request: ExecutionClaimRequest
) -> ExecutionCreationResult:
    """Insert (or idempotently replay) the execution row. No authorization.

    The create half is shared by the ordinary and approval-consuming claims so
    their metadata, fingerprint inputs and replay handling cannot drift apart.
    Only the authorization half differs, because only one of them spends an
    approval.
    """
    if type(request) is not ExecutionClaimRequest:  # pylint: disable=unidiomatic-typecheck
        raise TypeError("claim_execution requires an exact ExecutionClaimRequest")
    executions = ExecutionService(conn)
    return executions.create_execution_checked(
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


def claim_execution(
    conn: sqlite3.Connection, request: ExecutionClaimRequest
) -> ExecutionClaim:
    """Create and authorize one execution row, or replay an existing claim.

    The ordinary (ALLOW/WARN) path. A replayed row that is already AUTHORIZED is
    a valid claim replay and is deliberately NOT transitioned again — re-running
    the transition would fail the matrix and turn a benign duplicate into an
    error. Approval-consuming claims go through ``_approval_claim_attempt``,
    which cannot share this replay rule because it must also prove the approval
    is bound to this very execution.
    """
    executions = ExecutionService(conn)
    created = _create_claim(conn, request)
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

    ORDER IS LOAD-BEARING, and it is the reverse of what it once was:

        create execution -> consume approval -> authorize execution -> audit

    Consumption used to run last, because
    ``escalations.authorization_execution_id`` has a foreign key to
    ``executions`` and the row must exist before consumption can name it. It
    still must — but the row is created here, first, so consuming next is legal.
    Consuming BEFORE the transition is what lets migration 030's trigger verify
    the binding at the moment the status becomes ``authorized``; a database-level
    defense cannot check a row that has not been written yet.

    Retrying this is safe precisely because it is all-or-nothing: a contended
    attempt rolls back completely, and the single-use consumption CAS means a
    second attempt either claims cleanly or fails loudly.
    """
    created = _create_claim(conn, request.execution)
    execution = created.execution
    if created.replayed:
        if execution.status is not ExecutionStatus.AUTHORIZED:
            raise ExecutionReplayConflictError(
                f"execution replay is already {execution.status.value}"
            )
        # A replayed AUTHORIZED row must already own the approval it claims;
        # anything else would report someone else's authorization as this one.
        # recover_consumed_approval rather than the bare binding check, because
        # the caller mints a capability from this result: it adds the same
        # "never re-issue after dispatch" and "never mint from an Execution API
        # authorization marker" rules the crash-window recovery applies.
        recovered = recover_consumed_approval(
            conn,
            approval_id=request.execution.approval_id,
            decision_id=request.execution.decision_id,
            action_id=request.execution.action_id,
            active_policy_version=request.active_policy_version,
        )
        if recovered is None:
            raise ApprovalAuthorizationError(
                f"execution {execution.execution_id!r} replayed as authorized but "
                f"approval {request.execution.approval_id!r} is unspent"
            )
        consumed, bound_execution_id = recovered
        if bound_execution_id != execution.execution_id:
            raise ApprovalAlreadyConsumedError(
                f"approval {request.execution.approval_id!r} authorized execution "
                f"{bound_execution_id!r}, not {execution.execution_id!r}"
            )
        return ApprovalClaim(
            execution_id=execution.execution_id, consumed=consumed
        )
    authorization = consume_and_authorize(
        conn,
        execution_id=execution.execution_id,
        active_policy_version=request.active_policy_version,
        capability_id=request.execution.capability_id,
        actor=request.execution.actor_id,
        audit_actor_id=request.execution.executor_id,
        request_id=request.execution.request_id,
    )
    if authorization.consumed is None:
        # Unreachable: a non-ESCALATE decision raises inside the service before
        # this point. Never fabricate a claim whose approval was not spent.
        raise ApprovalAuthorizationError(
            f"execution {execution.execution_id!r} authorized without consuming "
            f"approval {request.execution.approval_id!r}"
        )
    return ApprovalClaim(
        execution_id=execution.execution_id, consumed=authorization.consumed
    )
