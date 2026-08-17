"""The one place a PENDING Execution becomes AUTHORIZED.

Audit Gate 1 items 1-3. ``consume_approval_for_execution`` has always been the
single-use primitive, but only the guarded paths reached it: the raw Execution
HTTP API called ``ExecutionService.authorize_execution`` directly, and that
method knows nothing about ``authorization_consumed_at``,
``authorization_superseded_at``, ``identity_source``, ``conditions_json`` or
``policy_version``. One APPROVED ESCALATE approval could therefore drive any
number of distinct Executions to EXECUTING with its consumption columns still
NULL. This module closes that by giving every path — HTTP, SDK, AgentRuntime,
the GitHub gateway and the guarded executors — the same authorization step.

ORDER IS LOAD-BEARING, and it is the reverse of what it used to be::

    create execution -> consume approval -> authorize execution -> audit

Consumption used to run LAST, because ``escalations.authorization_execution_id``
has a foreign key to ``executions`` and the row must exist before consumption
can name it. It still must — but the row is created by the caller, before this
function is reached, so consuming first is legal. Doing it first is what lets
migration 030's ``BEFORE UPDATE`` trigger verify the binding at the moment the
status becomes ``authorized``: a database-level defense cannot check a row that
has not been written yet. All steps run in ONE transaction, so no observable
outcome changes; what changes is what SQLite is able to enforce.

Two entry points, because two callers need different transaction ownership:

* :func:`consume_and_authorize` manages NO transaction. It is reachable from the
  retry loop's transaction attempt (see ``scripts/retry_call_graph.py``), where
  opening, committing or rolling back would remove exactly the property that
  makes retrying sound.
* :func:`authorize_execution_atomically` is the standalone boundary for callers
  that own nothing yet — the HTTP route. It takes the write lock BEFORE its
  first read (see :func:`voscus.db.txn.immediate_transaction`) so two concurrent
  authorizations of one approval produce a typed conflict rather than
  ``database is locked``.
"""

from __future__ import annotations

import logging
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from typing import Final

from voscus.approvals.authorization import (
    ApprovalAlreadyConsumedError,
    ApprovalAuthorizationError,
    ApprovalBindingMismatchError,
    ConsumedApproval,
    assert_consumed_binding,
    consume_approval_for_execution,
)
from voscus.db import domain_store
from voscus.db.errors import (
    ExecutionNotFoundError,
    ExecutionServiceError,
    ExecutionStaleStateError,
)
from voscus.db.execution_service import ExecutionService
from voscus.db.store import append_audit_event
from voscus.db.txn import immediate_transaction, unit_of_work
from voscus.domain_model.common import ExecutionTransitionError
from voscus.domain_model.enums import AuthorizationDisposition, ExecutionStatus
from voscus.domain_model.execution import Execution
from voscus.domain_model.relationships import authorization_disposition

__all__ = [
    "ExecutionAuthorization",
    "consume_and_authorize",
    "authorize_execution_atomically",
]

_log = logging.getLogger(__name__)

_AUDIT_SCHEMA_VERSION = "1.0"

# Every authorization failure this module expects to surface. Each carries a
# stable ``code`` used as the rejection's reason_code and as the HTTP error code.
_EXPECTED_AUTHORIZATION_FAILURES = (
    ApprovalAuthorizationError,
    ExecutionServiceError,
    ExecutionTransitionError,
)

# Failures whose DURABLE audit reason is not their exception's ``code``.
# ``ExecutionTransitionError`` carries none at all, and ``ExecutionStaleStateError``
# carries an HTTP code that differs from the reason ExecutionService itself
# records. Both are spelled here so the rejection this module re-appends is
# byte-identical to the one ExecutionService writes for the same failure
# (execution_service.py: ``invalid_transition`` in _persist_transition,
# ``stale_state`` in _handle_stale). Ordered most-specific-first and matched by
# TYPE only — never by parsing ``str(exc)``.
_AUDIT_REASON_BY_TYPE: tuple[tuple[type[Exception], str], ...] = (
    (ExecutionStaleStateError, "stale_state"),
    (ExecutionTransitionError, "invalid_transition"),
)

# For anything unmapped and code-less. A stable, obviously-generic marker rather
# than ``type(exc).__name__``: an exception class name is an internal detail, and
# writing one into the append-only audit would publish it permanently and make
# the reason vocabulary change silently whenever a class is renamed.
_UNCLASSIFIED_AUDIT_REASON: Final[str] = "authorization_rejected"


@dataclass(frozen=True, slots=True)
class ExecutionAuthorization:
    """The outcome of authorizing exactly one Execution.

    ``consumed`` is None for ALLOW/WARN, which spend no approval. ``replayed``
    is True only when the approval was already bound to THIS Execution and the
    complete binding revalidated — never when another Execution won.
    """

    execution: Execution
    consumed: ConsumedApproval | None
    replayed: bool


def _load_execution(conn: sqlite3.Connection, execution_id: str) -> Execution:
    execution = domain_store.load_execution(conn, execution_id)
    if execution is None:
        raise ExecutionNotFoundError(f"no execution with id {execution_id!r}")
    return execution


def _consumed_binding(conn: sqlite3.Connection, approval_id: str) -> str | None:
    """The execution this approval is already bound to, or None if unspent.

    Deliberately a routing read, not a validation: it decides WHICH of the three
    cases applies so each can raise the error that is actually true. The
    validation ladder stays in ``voscus.approvals.authorization``.
    """
    row = conn.execute(
        """
        SELECT authorization_execution_id, authorization_consumed_at
          FROM escalations
         WHERE escalation_id = ?
        """,
        (approval_id,),
    ).fetchone()
    if row is None or row["authorization_consumed_at"] is None:
        return None
    return row["authorization_execution_id"]


def _replay_consumed(  # pylint: disable=too-many-arguments
    conn: sqlite3.Connection,
    execution: Execution,
    *,
    approval_id: str,
    bound_execution_id: str | None,
    active_policy_version: str,
) -> ExecutionAuthorization:
    """Resolve an approval that is already consumed.

    Bound to a DIFFERENT Execution is the single-use violation this whole module
    exists to stop: the caller's Execution is left untouched and PENDING.

    Bound to THIS Execution is only a safe replay while the Execution is still
    AUTHORIZED. Once it is EXECUTING or terminal the transition matrix is the
    authority — returning a successful "replay" after dispatch would tell the
    caller its work was freshly authorized when it may already have run.
    """
    if bound_execution_id != execution.execution_id:
        raise ApprovalAlreadyConsumedError(
            f"approval {approval_id!r} already authorized execution "
            f"{bound_execution_id!r}; it cannot authorize "
            f"{execution.execution_id!r}"
        )
    if execution.status is not ExecutionStatus.AUTHORIZED:
        if execution.status is ExecutionStatus.PENDING:
            # Consumed, bound here, yet never transitioned: the two halves are
            # supposed to commit together, so this pairing cannot arise from any
            # current code path. Fail closed rather than "repair" it silently.
            raise ApprovalBindingMismatchError(
                f"approval {approval_id!r} is consumed and bound to pending "
                f"execution {execution.execution_id!r}; the binding is inconsistent"
            )
        raise ExecutionTransitionError(
            f"execution {execution.execution_id!r} is "
            f"{execution.status.value!r}; it cannot be authorized again"
        )
    consumed = assert_consumed_binding(
        conn,
        approval_id=approval_id,
        decision_id=execution.decision_id,
        action_id=execution.action_id,
        active_policy_version=active_policy_version,
        expected_execution_id=execution.execution_id,
    )
    return ExecutionAuthorization(
        execution=execution, consumed=consumed, replayed=True
    )


def consume_and_authorize(  # pylint: disable=too-many-arguments
    conn: sqlite3.Connection,
    *,
    execution_id: str,
    active_policy_version: str,
    capability_id: str,
    actor: str = "system",
    audit_actor_id: str | None = None,
    request_id: str | None = None,
    now: datetime | None = None,
) -> ExecutionAuthorization:
    """Consume the approval (if any) and move the Execution PENDING -> AUTHORIZED.

    CALLER OWNS THE TRANSACTION — this never opens, commits or rolls back one.
    Both halves must land together: an approval spent without an authorized
    Execution has leaked authority, and an authorized ESCALATE Execution without
    a spent approval is the bypass this module removes.

    The disposition comes from the DECISION, never from the presence of an
    ``approval_id``. Routing on the column would consume an approval before
    discovering the decision is ALLOW, and ``ExecutionService`` already owns the
    "ALLOW must not carry an approval_id" rule.

    ``actor`` attributes the state transition; ``audit_actor_id`` attributes the
    ``approval_authorization_consumed`` event and defaults to ``actor``. They
    differ on the guarded paths, where the transition is attributed to the acting
    identity and the consumption to the executor that performed it — a
    distinction those audit trails already record.
    """
    execution = _load_execution(conn, execution_id)
    executions = ExecutionService(conn)
    decision = domain_store.load_decision(conn, execution.decision_id)
    escalates = decision is not None and (
        authorization_disposition(decision) is AuthorizationDisposition.ESCALATE
    )
    if not escalates or execution.approval_id is None:
        # ALLOW/WARN, DENY, a missing decision, and ESCALATE-without-approval all
        # belong to ExecutionService: it raises the specific typed error and
        # records the rejection. Nothing here should second-guess it.
        authorized = executions.authorize_execution(
            execution_id, actor=actor, request_id=request_id, now=now
        )
        return ExecutionAuthorization(
            execution=authorized, consumed=None, replayed=False
        )

    approval_id = execution.approval_id
    bound_execution_id = _consumed_binding(conn, approval_id)
    if bound_execution_id is not None:
        return _replay_consumed(
            conn,
            execution,
            approval_id=approval_id,
            bound_execution_id=bound_execution_id,
            active_policy_version=active_policy_version,
        )

    return _spend_and_transition(
        conn,
        execution,
        approval_id=approval_id,
        active_policy_version=active_policy_version,
        capability_id=capability_id,
        actor=actor,
        audit_actor_id=audit_actor_id if audit_actor_id is not None else actor,
        request_id=request_id,
        now=now,
    )


def _spend_and_transition(  # pylint: disable=too-many-arguments
    conn: sqlite3.Connection,
    execution: Execution,
    *,
    approval_id: str,
    active_policy_version: str,
    capability_id: str,
    actor: str,
    audit_actor_id: str,
    request_id: str | None,
    now: datetime | None,
) -> ExecutionAuthorization:
    """Spend the approval, then transition — in that order, one transaction.

    Consuming first is what makes migration 030's trigger able to verify the
    binding as the status becomes ``authorized``. If either half raises, the
    caller's transaction rolls both back: an approval is never spent without an
    authorized Execution, and an ESCALATE Execution never reaches AUTHORIZED
    without a spent approval.
    """
    executions = ExecutionService(conn)
    consumed = consume_approval_for_execution(
        conn,
        approval_id=approval_id,
        decision_id=execution.decision_id,
        action_id=execution.action_id,
        capability_id=capability_id,
        execution_id=execution.execution_id,
        active_policy_version=active_policy_version,
        now=now,
    )
    authorized = executions.authorize_execution(
        execution.execution_id, actor=actor, request_id=request_id, now=now
    )
    append_audit_event(
        conn,
        event_type="approval_authorization_consumed",
        actor_type="system",
        actor_id=audit_actor_id,
        action_id=execution.action_id,
        decision_id=execution.decision_id,
        escalation_id=approval_id,
        execution_id=execution.execution_id,
        metadata={
            "audit_schema_version": _AUDIT_SCHEMA_VERSION,
            **consumed.audit_summary(),
        },
    )
    return ExecutionAuthorization(
        execution=authorized, consumed=consumed, replayed=False
    )


def _audit_reason_code(exc: Exception) -> str:
    """The stable reason_code recorded for a refused authorization.

    Approval failures and ``ExecutionServiceError`` subclasses already carry a
    stable class-level ``code``; the transition family is mapped explicitly
    above. Nothing derives a reason from an exception's class name.
    """
    for exc_type, reason in _AUDIT_REASON_BY_TYPE:
        if isinstance(exc, exc_type):
            return reason
    code = getattr(exc, "code", None)
    if isinstance(code, str) and code:
        return code
    return _UNCLASSIFIED_AUDIT_REASON


def _record_rejection(
    conn: sqlite3.Connection,
    execution: Execution | None,
    exc: Exception,
    *,
    actor: str,
    request_id: str | None,
) -> None:
    """Re-append the rejection that rolled back with the failed transaction.

    ``ExecutionService`` writes an ``execution_transition_rejected`` event before
    raising, and standalone that event commits on its own. Inside this module's
    transaction it does not: it rolls back with the failure, which is correct for
    the state but would silently erase the record of a refused authorization. So
    it is written again here, once, after the rollback.

    An audit failure never converts the outcome. The caller's typed exception is
    still raised by the caller; this only logs.
    """
    if execution is None:
        return
    reason_code = _audit_reason_code(exc)
    try:
        with unit_of_work(conn):
            append_audit_event(
                conn,
                action_id=execution.action_id,
                decision_id=execution.decision_id,
                escalation_id=execution.approval_id,
                execution_id=execution.execution_id,
                event_type="execution_transition_rejected",
                actor_type="system",
                actor_id=actor,
                metadata={
                    "audit_schema_version": _AUDIT_SCHEMA_VERSION,
                    "execution_id": execution.execution_id,
                    "previous_status": execution.status.value,
                    "new_status": ExecutionStatus.AUTHORIZED.value,
                    "request_id": request_id,
                    "attempt_number": execution.attempt_number,
                    "actor": actor,
                    "reason_code": reason_code,
                },
            )
    except (sqlite3.Error, ValueError, TypeError):
        # Fail loudly in the log, never in the caller's error contract: turning
        # an audit problem into a different exception would misreport WHY the
        # authorization failed, and swallowing the original would be worse.
        _log.error(
            "voscus.execution_authorization.rejection_audit_failed",
            extra={"request_id": request_id, "reason_code": reason_code},
        )


def authorize_execution_atomically(  # pylint: disable=too-many-arguments
    conn: sqlite3.Connection,
    *,
    execution_id: str,
    active_policy_version: str,
    capability_id: str,
    actor: str = "system",
    request_id: str | None = None,
    now: datetime | None = None,
) -> ExecutionAuthorization:
    """Standalone transaction boundary around :func:`consume_and_authorize`.

    For callers that own no transaction yet — the Execution HTTP API. Serialized
    with ``BEGIN IMMEDIATE`` because the first act is a read that decides a
    write: without it, two connections both read an unconsumed approval and one
    loses the lock upgrade with ``database is locked`` instead of the typed
    single-use conflict.

    NOT for use inside an existing owned transaction. It composes correctly, but
    its post-rollback rejection audit then rolls back with the owner instead of
    committing independently — guarded callers use :func:`consume_and_authorize`
    directly and own their own audit.
    """
    try:
        with immediate_transaction(conn):
            return consume_and_authorize(
                conn,
                execution_id=execution_id,
                active_policy_version=active_policy_version,
                capability_id=capability_id,
                actor=actor,
                request_id=request_id,
                now=now,
            )
    except ExecutionNotFoundError:
        raise  # nothing to record a rejection against
    except _EXPECTED_AUTHORIZATION_FAILURES as exc:
        _record_rejection(
            conn,
            domain_store.load_execution(conn, execution_id),
            exc,
            actor=actor,
            request_id=request_id,
        )
        raise
