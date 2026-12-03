# pylint: disable=too-many-lines  # one state machine; splitting it would
# put transitions and their guards in different files.
"""ExecutionService — the single authoritative execution state machine.

Every execution status change goes through this service. It is the ONLY writer
of ``executions.status``; no controller, connector, SDK, guarded executor, or
lower-level store helper may change it directly. Each public operation maps to
exactly one transition edge (see docs/execution-state-machine.md), validates the
static transition matrix, enforces authorization, updates the row via a
compare-and-swap on the expected current status, and appends its audit event
atomically. Rejected attempts against an existing execution are audited in a
committed transaction *before* the public exception is raised.

This service is designed as the backend the upcoming Phase 1 execution HTTP API
and Python SDK will wrap — they must call these operations, never introduce a
second state machine.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Mapping

from voscus.db import domain_store
from voscus.db.errors import (
    ApprovalExpiredError,
    ApprovalRequiredError,
    ExecutionNotAuthorizedError,
    ExecutionNotFoundError,
    ExecutionLeaseBusyError,
    ExecutionLeaseFencedError,
    ExecutionDeadlineExceededError,
    ExecutionOutcomeUnknownError,
    ExecutionAttemptConflictError,
    ExecutionStaleStateError,
    IdempotencyConflictError,
    ReauthorizationRequiredError,
)
from voscus.db.serialization import dumps_json
from voscus.db.store import append_audit_event
from voscus.db.txn import unit_of_work
from voscus.domain_model.common import (
    FINGERPRINT_OP_CREATE,
    FINGERPRINT_OP_RETRY,
    ExecutionTransitionError,
    compute_request_fingerprint,
    utc_now,
    validate_idempotency_key,
    validate_request_id,
)
from voscus.domain_model.enums import (
    RECONCILABLE_EXECUTION_STATUSES,
    RETRYABLE_EXECUTION_STATUSES,
    AuthorizationDisposition,
    ExecutionStatus,
)
from voscus.domain_model.action import Action
from voscus.domain_model.execution import Execution, ExecutionValidationError
from voscus.domain_model.execution_transitions import validate_transition
from voscus.domain_model.relationships import authorization_disposition

_AUDIT_SCHEMA_VERSION = "1.0"

# Execution fields the service may change in a transition. observed_effects maps
# to the observed_effects_json column; everything else is a same-named column.
_TRANSITION_FIELDS = (
    "status", "authorized_at", "started_at", "completed_at", "timed_out_at",
    "unknown_at", "cancelled_at", "last_reconciliation_attempt_at", "result_summary",
    "result_reference", "failure_code", "failure_summary", "cancellation_reason",
    "observed_effects",
)


@dataclass(frozen=True, slots=True)
class ExecutionCreationResult:
    """Result of a create/create-retry attempt.

    ``replayed`` is True when an idempotency key matched an existing execution
    (identical request fingerprint) and that stored execution was returned
    instead of a fresh insert. The HTTP layer uses this to distinguish a new
    creation (201) from an idempotent replay (200) WITHOUT re-querying or
    inspecting timestamps.
    """

    execution: Execution
    replayed: bool


@dataclass(frozen=True, slots=True)
class ExecutionLease:
    """A fenced, durable ownership grant for one execution worker."""

    execution_id: str
    lease_owner: str
    fencing_token: int
    lease_expires_at: datetime
    execution_deadline_at: datetime


class _StaleCas(Exception):
    """Internal: a compare-and-swap matched zero rows inside a transaction."""


@dataclass(frozen=True, slots=True)
class OwnedActionResult:
    """An Action lookup plus WHY it failed, when it did.

    ``outcome`` is one of ``"owned"``, ``"not_found"`` or ``"not_owned"``. Three
    states rather than an optional Action, because the executions surface renders
    the last two differently (404 vs 403) and a bare ``None`` cannot say which.
    """

    action: Action | None
    outcome: str

    @property
    def ok(self) -> bool:
        return self.outcome == "owned"


class ExecutionService:  # pylint: disable=too-many-public-methods
    """Authoritative execution state machine over a single SQLite connection."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    @property
    def connection(self) -> sqlite3.Connection:
        """Exposed for tests/diagnostics only; application code uses the service API."""
        return self._conn

    # ------------------------------------------------------------------
    # Durable worker ownership
    # ------------------------------------------------------------------

    def claim_execution(  # pylint: disable=too-many-arguments,too-many-locals
        self, execution_id: str, *, lease_owner: str, lease_seconds: int = 300,
        deadline_seconds: int = 3600, now: datetime | None = None,
    ) -> ExecutionLease:
        """Claim an AUTHORIZED execution; never reclaim possibly-dispatched work."""
        moment = _aware(now or utc_now())
        if not isinstance(lease_owner, str) or not lease_owner.strip():
            raise ExecutionLeaseFencedError("execution lease owner is required")
        if lease_seconds < 1 or deadline_seconds < 1:
            raise ExecutionDeadlineExceededError("execution lease durations must be positive")
        with unit_of_work(self._conn):
            row = self._lease_row(execution_id)
            status = ExecutionStatus(row["status"])
            existing_deadline = _parse_optional_ts(row["execution_deadline_at"])
            deadline = existing_deadline or (moment + timedelta(seconds=deadline_seconds))
            if deadline <= moment:
                raise ExecutionDeadlineExceededError("execution deadline has elapsed")
            expires = _parse_optional_ts(row["lease_expires_at"])
            if status is ExecutionStatus.EXECUTING:
                raise ExecutionOutcomeUnknownError(
                    "executing work cannot be reclaimed or redispatched"
                )
            if status is not ExecutionStatus.AUTHORIZED:
                raise ExecutionLeaseFencedError("execution is not claimable")
            if expires is not None and expires > moment:
                if row["lease_owner"] == lease_owner:
                    return _lease_from_row(row)
                raise ExecutionLeaseBusyError("another worker owns the execution")
            lease_expires = min(moment + timedelta(seconds=lease_seconds), deadline)
            cursor = self._conn.execute(
                "UPDATE executions SET lease_owner = ?, lease_expires_at = ?, "
                "heartbeat_at = ?, execution_deadline_at = ?, "
                "fencing_token = fencing_token + 1 "
                "WHERE execution_id = ? AND status = 'authorized' "
                "AND fencing_token = ? "
                "AND (lease_expires_at IS NULL OR lease_expires_at <= ?)",
                (lease_owner.strip(), lease_expires.isoformat(), moment.isoformat(),
                 deadline.isoformat(), execution_id, row["fencing_token"],
                 moment.isoformat()),
            )
            if cursor.rowcount != 1:
                raise ExecutionLeaseBusyError("another worker won the execution claim")
        fresh = self._lease_row(execution_id)
        return _lease_from_row(fresh)

    def heartbeat_execution(
        self, lease: ExecutionLease, *, lease_seconds: int = 300,
        now: datetime | None = None,
    ) -> ExecutionLease:
        """Extend a live lease without crossing its absolute execution deadline."""
        moment = _aware(now or utc_now())
        if lease_seconds < 1 or lease.execution_deadline_at <= moment:
            raise ExecutionDeadlineExceededError("execution deadline has elapsed")
        expires = min(moment + timedelta(seconds=lease_seconds),
                      lease.execution_deadline_at)
        with unit_of_work(self._conn):
            cursor = self._conn.execute(
                "UPDATE executions SET heartbeat_at = ?, lease_expires_at = ? "
                "WHERE execution_id = ? AND lease_owner = ? AND fencing_token = ? "
                "AND status IN ('authorized', 'executing') "
                "AND lease_expires_at > ? AND execution_deadline_at > ?",
                (moment.isoformat(), expires.isoformat(), lease.execution_id,
                 lease.lease_owner, lease.fencing_token, moment.isoformat(),
                 moment.isoformat()),
            )
            if cursor.rowcount != 1:
                raise ExecutionLeaseFencedError("execution lease is stale or expired")
        return ExecutionLease(
            execution_id=lease.execution_id, lease_owner=lease.lease_owner,
            fencing_token=lease.fencing_token, lease_expires_at=expires,
            execution_deadline_at=lease.execution_deadline_at,
        )

    def resolve_execution_lease(
        self, execution_id: str, *, lease_owner: str, fencing_token: int,
    ) -> ExecutionLease:
        """Resolve an untrusted wire reference to server-owned lease state.

        Callers never supply expiry or deadline timestamps.  HTTP/SDK workers
        carry only the owner and monotonic token; this method reloads the
        authoritative timestamps which the fenced transition CAS then checks.
        """
        if not isinstance(lease_owner, str) or not lease_owner.strip():
            raise ExecutionLeaseFencedError("execution lease owner is required")
        if isinstance(fencing_token, bool) or not isinstance(fencing_token, int):
            raise ExecutionLeaseFencedError("execution fencing token is invalid")
        row = self._lease_row(execution_id)
        if (row["lease_owner"] != lease_owner.strip()
                or row["fencing_token"] != fencing_token):
            raise ExecutionLeaseFencedError("execution lease is stale or replaced")
        return _lease_from_row(row)

    def _lease_row(self, execution_id: str):
        row = self._conn.execute(
            "SELECT execution_id, status, lease_owner, lease_expires_at, heartbeat_at, "
            "fencing_token, execution_deadline_at FROM executions WHERE execution_id = ?",
            (execution_id,),
        ).fetchone()
        if row is None:
            raise ExecutionNotFoundError(f"execution {execution_id!r} not found")
        return row

    # ------------------------------------------------------------------
    # Creation
    # ------------------------------------------------------------------

    def create_execution(  # pylint: disable=too-many-arguments,too-many-locals
        self,
        *,
        action_id: str,
        decision_id: str,
        executor_type: str,
        executor_id: str,
        request_id: str,
        idempotency_key: str,
        approval_id: str | None = None,
        project_id: str | None = None,
        session_id: str | None = None,
        run_id: str | None = None,
        metadata: Mapping[str, Any] | None = None,
        actor: str = "system",
    ) -> Execution:
        """Create a new PENDING Execution, returning the stored Execution.

        Backward-compatible thin wrapper over create_execution_checked() that
        discards the replay flag — existing callers keep their Execution return.
        Use create_execution_checked() when the new-vs-replay distinction matters
        (e.g. the HTTP layer choosing 201 vs 200).
        """
        return self.create_execution_checked(
            action_id=action_id, decision_id=decision_id, executor_type=executor_type,
            executor_id=executor_id, request_id=request_id, approval_id=approval_id,
            project_id=project_id, session_id=session_id, run_id=run_id,
            idempotency_key=idempotency_key, metadata=metadata, actor=actor,
        ).execution

    def create_execution_checked(  # pylint: disable=too-many-arguments,too-many-locals
        self,
        *,
        action_id: str,
        decision_id: str,
        executor_type: str,
        executor_id: str,
        request_id: str,
        idempotency_key: str,
        approval_id: str | None = None,
        project_id: str | None = None,
        session_id: str | None = None,
        run_id: str | None = None,
        metadata: Mapping[str, Any] | None = None,
        actor: str = "system",
    ) -> ExecutionCreationResult:
        """Create a new PENDING Execution and report whether it was replayed.

        The server computes request_fingerprint (it is never a caller input).
        The required idempotency_key resolves a duplicate insert against
        (project_id, idempotency_key): an identical request returns the existing
        Execution with ``replayed=True``; a materially different one raises
        IdempotencyConflictError. A second root for the Decision raises
        ExecutionAttemptConflictError even under a different key. An unrelated
        IntegrityError is re-raised unchanged.
        """
        validate_request_id(request_id, ExecutionValidationError)
        idempotency_key = validate_idempotency_key(
            idempotency_key, ExecutionValidationError
        )
        fingerprint = compute_request_fingerprint(
            operation=FINGERPRINT_OP_CREATE,
            action_id=action_id, decision_id=decision_id, approval_id=approval_id,
            project_id=project_id, session_id=session_id, run_id=run_id,
            executor_type=executor_type, executor_id=executor_id,
        )
        execution = Execution(
            action_id=action_id, decision_id=decision_id, approval_id=approval_id,
            project_id=project_id, session_id=session_id, run_id=run_id,
            status=ExecutionStatus.PENDING, executor_type=executor_type, executor_id=executor_id,
            request_id=request_id, request_fingerprint=fingerprint, idempotency_key=idempotency_key,
            attempt_number=1, metadata=dict(metadata) if metadata is not None else {},
        )
        stored, replayed = self._insert_with_idempotency(execution, fingerprint, actor)
        return ExecutionCreationResult(execution=stored, replayed=replayed)

    def _insert_with_idempotency(
        self, execution: Execution, fingerprint: str, actor: str
    ) -> tuple[Execution, bool]:
        """Insert the execution, or return the existing idempotent match.

        Returns (execution, replayed): (fresh_execution, False) on a new insert,
        (existing_execution, True) when the (project_id, idempotency_key) already
        maps to an identical request fingerprint.
        """
        try:
            with unit_of_work(self._conn):
                domain_store.insert_execution(self._conn, execution)
                self._audit(
                    execution, previous=None, new=execution.status,
                    event_type="execution_recorded", actor=actor, request_id=execution.request_id,
                )
        except sqlite3.IntegrityError:
            assert execution.idempotency_key is not None
            existing = domain_store.find_execution_by_idempotency_key(
                self._conn, execution.project_id, execution.idempotency_key
            )
            attempt = domain_store.find_execution_by_attempt_identity(
                self._conn,
                decision_id=execution.decision_id,
                retry_of_execution_id=execution.retry_of_execution_id,
            )
            if existing is None:
                if attempt is not None:
                    raise ExecutionAttemptConflictError(
                        "the logical execution attempt already exists "
                        f"(execution {attempt.execution_id!r})"
                    ) from None
                # Unrelated integrity failure (FK/CHECK/PK/other unique) — never
                # a masked idempotency response.
                raise
            if existing.request_fingerprint != fingerprint:
                raise IdempotencyConflictError(
                    f"idempotency_key already maps to a different request "
                    f"(execution {existing.execution_id!r})"
                ) from None
            return existing, True
        return execution, False

    # ------------------------------------------------------------------
    # Authorization and lifecycle transitions
    # ------------------------------------------------------------------

    def authorize_execution(
        self, execution_id: str, *, actor: str = "system", request_id: str | None = None,
        now: datetime | None = None,
    ) -> Execution:
        """PENDING -> AUTHORIZED once every authorization invariant passes.

        On failure, an execution_transition_rejected audit event is committed
        before the specific error is raised.
        """
        now = now or utc_now()
        current = self._load_or_raise(execution_id)
        self._authorize_or_reject(current, actor=actor, request_id=request_id, now=now)
        target = self._with_changes(current, status=ExecutionStatus.AUTHORIZED, authorized_at=now)
        return self._persist_transition(current, target, actor=actor, request_id=request_id)

    def start_execution(  # pylint: disable=too-many-arguments
        self, execution_id: str, *, actor: str = "system", request_id: str | None = None,
        now: datetime | None = None, lease: ExecutionLease | None = None,
    ) -> Execution:
        """AUTHORIZED -> EXECUTING, re-checking approval expiration at dispatch.

        An approved Approval is immutable after response, so only its expiration
        is re-checked. If it expired after authorization, the execution is
        CANCELLED (approval_expired_before_dispatch) instead of started.
        """
        now = now or utc_now()
        current = self._load_or_raise(execution_id)
        if current.approval_id is not None and self._approval_expired_now(current, now):
            target = self._with_changes(
                current, status=ExecutionStatus.CANCELLED, completed_at=now,
                cancelled_at=now, cancellation_reason="approval_expired_before_dispatch",
            )
            return self._persist_transition(
                current, target, actor=actor, request_id=request_id,
                lease=lease, now=now,
            )
        target = self._with_changes(current, status=ExecutionStatus.EXECUTING, started_at=now)
        return self._persist_transition(
            current, target, actor=actor, request_id=request_id, lease=lease, now=now,
        )

    def complete_execution(  # pylint: disable=too-many-arguments
        self, execution_id: str, *, result_summary: str | None = None,
        result_reference: str | None = None, observed_effects: Mapping[str, Any] | None = None,
        actor: str = "system", request_id: str | None = None, now: datetime | None = None,
        lease: ExecutionLease | None = None,
    ) -> Execution:
        """EXECUTING -> SUCCEEDED (positively confirmed success)."""
        now = now or utc_now()
        current = self._load_or_raise(execution_id)
        target = self._with_changes(
            current, status=ExecutionStatus.SUCCEEDED, completed_at=now,
            result_summary=result_summary, result_reference=result_reference,
            observed_effects=observed_effects,
        )
        return self._persist_transition(
            current, target, actor=actor, request_id=request_id, lease=lease, now=now,
        )

    def fail_execution(  # pylint: disable=too-many-arguments
        self, execution_id: str, *, failure_code: str, failure_summary: str | None = None,
        observed_effects: Mapping[str, Any] | None = None, actor: str = "system",
        request_id: str | None = None, now: datetime | None = None,
        lease: ExecutionLease | None = None,
    ) -> Execution:
        """PENDING/AUTHORIZED/EXECUTING -> FAILED (positively confirmed failure)."""
        now = now or utc_now()
        current = self._load_or_raise(execution_id)
        target = self._with_changes(
            current, status=ExecutionStatus.FAILED, completed_at=now,
            failure_code=failure_code, failure_summary=failure_summary,
            observed_effects=observed_effects,
        )
        return self._persist_transition(
            current, target, actor=actor, request_id=request_id, lease=lease, now=now,
        )

    def cancel_execution(  # pylint: disable=too-many-arguments
        self, execution_id: str, *, reason: str, actor: str = "system",
        request_id: str | None = None, now: datetime | None = None,
    ) -> Execution:
        """PENDING/AUTHORIZED -> CANCELLED (pre-dispatch; local request is enough).

        Refuses an EXECUTING execution: a dispatched operation can only be
        cancelled with positive executor confirmation via
        confirm_execution_cancelled(), or moved to UNKNOWN.
        """
        now = now or utc_now()
        current = self._load_or_raise(execution_id)
        if current.status == ExecutionStatus.EXECUTING:
            self._commit_rejection(
                current, ExecutionStatus.CANCELLED, actor=actor,
                request_id=request_id, reason_code="cancel_requires_confirmation",
            )
            raise ExecutionTransitionError(
                f"execution {execution_id!r} is executing; use confirm_execution_cancelled() "
                "with executor confirmation, or mark_execution_unknown()"
            )
        target = self._with_changes(
            current, status=ExecutionStatus.CANCELLED, completed_at=now,
            cancelled_at=now, cancellation_reason=reason,
        )
        return self._persist_transition(current, target, actor=actor, request_id=request_id)

    def confirm_execution_cancelled(  # pylint: disable=too-many-arguments
        self, execution_id: str, *, reason: str, confirmed_by_executor: bool,
        actor: str = "system", request_id: str | None = None, now: datetime | None = None,
        lease: ExecutionLease | None = None,
    ) -> Execution:
        """EXECUTING -> CANCELLED, only with positive executor confirmation.

        Without confirmation the dispatched operation's external effect cannot be
        ruled out, so cancellation is refused (use mark_execution_unknown()).
        """
        now = now or utc_now()
        current = self._load_or_raise(execution_id)
        if not confirmed_by_executor:
            self._commit_rejection(
                current, ExecutionStatus.CANCELLED, actor=actor,
                request_id=request_id, reason_code="cancel_requires_confirmation",
            )
            raise ExecutionTransitionError(
                f"execution {execution_id!r} cannot be cancelled from EXECUTING without "
                "positive executor confirmation"
            )
        target = self._with_changes(
            current, status=ExecutionStatus.CANCELLED, completed_at=now,
            cancelled_at=now, cancellation_reason=reason,
        )
        return self._persist_transition(
            current, target, actor=actor, request_id=request_id, lease=lease, now=now,
        )

    def mark_execution_timed_out(  # pylint: disable=too-many-arguments
        self, execution_id: str, *, actor: str = "system", request_id: str | None = None,
        now: datetime | None = None, lease: ExecutionLease | None = None,
    ) -> Execution:
        """EXECUTING -> TIMED_OUT. A timeout is not a failure — reconcile later."""
        now = now or utc_now()
        current = self._load_or_raise(execution_id)
        target = self._with_changes(current, status=ExecutionStatus.TIMED_OUT, timed_out_at=now)
        return self._persist_transition(
            current, target, actor=actor, request_id=request_id, lease=lease, now=now,
        )

    def mark_execution_unknown(  # pylint: disable=too-many-arguments
        self, execution_id: str, *, actor: str = "system", request_id: str | None = None,
        now: datetime | None = None, lease: ExecutionLease | None = None,
    ) -> Execution:
        """EXECUTING -> UNKNOWN (external outcome cannot be established)."""
        now = now or utc_now()
        current = self._load_or_raise(execution_id)
        target = self._with_changes(current, status=ExecutionStatus.UNKNOWN, unknown_at=now)
        return self._persist_transition(
            current, target, actor=actor, request_id=request_id, lease=lease, now=now,
        )

    def reconcile_execution(  # pylint: disable=too-many-arguments,too-many-locals
        self, execution_id: str, *, observed_outcome: ExecutionStatus | str,
        result_summary: str | None = None, result_reference: str | None = None,
        failure_code: str | None = None, failure_summary: str | None = None,
        evidence: Mapping[str, Any] | None = None, actor: str = "system",
        request_id: str | None = None, now: datetime | None = None,
    ) -> Execution:
        """Reconcile a TIMED_OUT/UNKNOWN execution using a trusted result lookup.

        Never resends the action — it records the observed outcome only. Resolves
        to SUCCEEDED/FAILED, moves TIMED_OUT -> UNKNOWN, or (already UNKNOWN and
        still unresolved) leaves the status unchanged and appends an
        execution_reconciliation_attempted audit event. Every attempt updates
        last_reconciliation_attempt_at.
        """
        now = now or utc_now()
        observed = _coerce_status(observed_outcome)
        current = self._load_or_raise(execution_id)
        if current.status not in RECONCILABLE_EXECUTION_STATUSES:
            self._commit_rejection(current, observed, actor=actor, request_id=request_id,
                                   reason_code="not_reconcilable")
            raise ExecutionTransitionError(
                f"execution {execution_id!r} status {current.status.value!r} is not reconcilable"
            )
        if observed == ExecutionStatus.UNKNOWN and current.status == ExecutionStatus.UNKNOWN:
            return self._record_unresolved_reconciliation(
                current, evidence=evidence, actor=actor, request_id=request_id, now=now
            )
        changes: dict[str, Any] = {"status": observed, "last_reconciliation_attempt_at": now}
        if observed == ExecutionStatus.UNKNOWN:
            changes["unknown_at"] = now
        elif observed == ExecutionStatus.SUCCEEDED:
            changes["completed_at"] = now
            changes["result_summary"] = result_summary
            changes["result_reference"] = result_reference
        elif observed == ExecutionStatus.FAILED:
            changes["completed_at"] = now
            changes["failure_code"] = failure_code
            changes["failure_summary"] = failure_summary
        else:
            raise ExecutionTransitionError(
                "reconcile observed_outcome must be succeeded/failed/unknown, "
                f"got {observed.value!r}"
            )
        target = self._with_changes(current, **changes)
        return self._persist_transition(
            current, target, actor=actor, request_id=request_id, evidence=evidence,
            event_type="execution_reconciliation_resolved",
        )

    # ------------------------------------------------------------------
    # Retry
    # ------------------------------------------------------------------

    def create_retry(  # pylint: disable=too-many-arguments,too-many-locals
        self, execution_id: str, *, request_id: str, idempotency_key: str,
        metadata: Mapping[str, Any] | None = None, actor: str = "system",
        now: datetime | None = None, active_policy_version: str | None = None,
    ) -> Execution:
        """Create a NEW PENDING Execution retrying a FAILED/CANCELLED one.

        Refuses SUCCEEDED/TIMED_OUT/UNKNOWN (reconcile uncertain outcomes first).
        For an ESCALATE disposition the original Decision + Approval may be
        reused only while the Approval is still fully authorizable AND UNSPENT —
        an Approval authorizes at most one Execution, so a parent that reached
        AUTHORIZED has already consumed it. In practice that means a FAILED or
        post-authorization CANCELLED parent needs a fresh Decision + Approval,
        while a pre-authorization cancellation (whose Approval was never
        consumed) may still reuse it. Otherwise ReauthorizationRequiredError is
        raised BEFORE any row is inserted, so no orphaned PENDING Execution is
        created. This method never creates Decisions or Approvals, and never
        adds another Approval to the original Decision.

        ``active_policy_version`` is required to reuse an ESCALATE Approval and
        ignored for ALLOW/WARN; omitting it on an ESCALATE retry fails closed.
        """
        now = now or utc_now()
        validate_request_id(request_id, ExecutionValidationError)
        idempotency_key = validate_idempotency_key(
            idempotency_key, ExecutionValidationError
        )
        previous = self._load_or_raise(execution_id)
        if previous.status not in RETRYABLE_EXECUTION_STATUSES:
            raise ExecutionTransitionError(
                f"execution {execution_id!r} status {previous.status.value!r} is not retryable "
                "(only FAILED or CANCELLED may seed a retry)"
            )
        self._require_valid_authorization_chain_for_retry(
            previous, now, active_policy_version
        )
        fingerprint = compute_request_fingerprint(
            operation=FINGERPRINT_OP_RETRY,
            action_id=previous.action_id, decision_id=previous.decision_id,
            approval_id=previous.approval_id, project_id=previous.project_id,
            session_id=previous.session_id, run_id=previous.run_id,
            executor_type=previous.executor_type, executor_id=previous.executor_id,
            retry_of_execution_id=previous.execution_id,
        )
        retry = Execution(
            action_id=previous.action_id, decision_id=previous.decision_id,
            approval_id=previous.approval_id, project_id=previous.project_id,
            session_id=previous.session_id, run_id=previous.run_id,
            status=ExecutionStatus.PENDING, executor_type=previous.executor_type,
            executor_id=previous.executor_id, request_id=request_id,
            request_fingerprint=fingerprint, idempotency_key=idempotency_key,
            retry_of_execution_id=previous.execution_id, attempt_number=previous.attempt_number + 1,
            metadata=dict(metadata) if metadata is not None else {},
        )
        return self._insert_with_idempotency(retry, fingerprint, actor)[0]

    # ------------------------------------------------------------------
    # Reads
    # ------------------------------------------------------------------

    def get_execution(self, execution_id: str) -> Execution | None:
        """Return the Execution, or None if it does not exist.

        **Unscoped by design.** Ownership on this surface derives from the
        owning Action, not from the Execution row, so it is resolved by
        :meth:`load_owned_action` and applied by the caller.
        """
        return domain_store.load_execution(self._conn, execution_id)

    def load_owned_action(self, action_id: str, *, agent_id: str) -> OwnedActionResult:
        """Load an Action and check that ``agent_id`` owns it.

        Ownership is ``actions.agent_id`` -- the same link ``/decisions``
        enforces. The predicate lived inline in the executions routes and was
        repeated at six call sites; it belongs here, where the Action is loaded.

        **Returns a discriminated result rather than raising one error.** This
        surface distinguishes an absent Action from one owned by someone else,
        and that distinction is deliberate: unlike the Session/Run reads, which
        are non-disclosing, an agent working against an Execution already knows
        the Action id it supplied. Collapsing the two into a single 404 would be
        a change to the disclosure contract, not a refactor -- so the outcomes
        stay separable and the route decides how to render them.
        """
        action = domain_store.load_canonical_action(self._conn, action_id)
        if action is None:
            return OwnedActionResult(action=None, outcome="not_found")
        if action.actor.actor_id != agent_id:
            return OwnedActionResult(action=None, outcome="not_owned")
        return OwnedActionResult(action=action, outcome="owned")

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _load_or_raise(self, execution_id: str) -> Execution:
        execution = domain_store.load_execution(self._conn, execution_id)
        if execution is None:
            raise ExecutionNotFoundError(f"no execution with id {execution_id!r}")
        return execution

    def _authorize_or_reject(
        self, current: Execution, *, actor: str, request_id: str | None, now: datetime
    ) -> None:
        """Enforce the authorization invariants for PENDING -> AUTHORIZED.

        Mirrors voscus.domain_model.relationships.assert_execution_authorized but
        raises the specific service errors (with stable API codes) and records a
        rejection before raising.

        The rejection commits on its own; inside a caller-owned transaction it
        does NOT, and rolls back with the claim that failed. That is the correct
        outcome there — the approval was not spent and no execution row survives,
        so there is nothing for a rejection event to describe — but it means this
        method does not promise a durable rejection record to every caller.
        """
        decision = domain_store.load_decision(self._conn, current.decision_id)
        approval = (
            domain_store.load_approval(self._conn, current.approval_id)
            if current.approval_id is not None else None
        )
        error = self._authorization_error(current, decision, approval, now)
        if error is not None:
            self._commit_rejection(current, ExecutionStatus.AUTHORIZED, actor=actor,
                                   request_id=request_id, reason_code=error.code)
            raise error

    def _authorization_error(  # pylint: disable=too-many-return-statements
        self, current: Execution, decision: Any, approval: Any, now: datetime
    ) -> Exception | None:
        if decision is None:
            return ExecutionNotAuthorizedError(
                f"decision {current.decision_id!r} not found for execution {current.execution_id!r}"
            )
        if decision.action_id != current.action_id:
            return ExecutionNotAuthorizedError(
                "execution action_id does not match its decision's action_id"
            )
        for attr in ("project_id", "session_id", "run_id"):
            ev, dv = getattr(current, attr), getattr(decision, attr)
            if ev is not None and dv is not None and ev != dv:
                return ExecutionNotAuthorizedError(
                    f"execution {attr} {ev!r} does not match decision {attr} {dv!r}"
                )
        disposition = authorization_disposition(decision)
        if disposition == AuthorizationDisposition.DENY:
            return ExecutionNotAuthorizedError(
                f"decision {decision.decision_id!r} disposition is DENY; cannot execute"
            )
        if disposition == AuthorizationDisposition.ALLOW:
            if current.approval_id is not None:
                return ExecutionNotAuthorizedError(
                    "ALLOW execution must not carry an approval_id"
                )
            return None
        # ESCALATE
        if approval is None:
            return ApprovalRequiredError(
                f"decision {decision.decision_id!r} is ESCALATE; an APPROVED approval is required"
            )
        if approval.decision_id != decision.decision_id or approval.action_id != decision.action_id:
            return ExecutionNotAuthorizedError(
                "approval does not authorize this execution's decision/action"
            )
        if approval.status.value != "approved":
            return ApprovalRequiredError(
                f"approval {approval.approval_id!r} status is "
                f"{approval.status.value!r}, not approved"
            )
        if approval.is_expired_as_of(now):
            return ApprovalExpiredError(f"approval {approval.approval_id!r} has expired")
        return None

    def _approval_expired_now(self, current: Execution, now: datetime) -> bool:
        """True if this ESCALATE execution's approval is no longer valid at dispatch."""
        decision = domain_store.load_decision(self._conn, current.decision_id)
        if decision is None or (
            authorization_disposition(decision) != AuthorizationDisposition.ESCALATE
        ):
            return False
        approval = domain_store.load_approval(self._conn, current.approval_id)
        if approval is None or approval.status.value != "approved":
            return True
        return approval.is_expired_as_of(now)

    def _require_valid_authorization_chain_for_retry(
        self, previous: Execution, now: datetime, active_policy_version: str | None
    ) -> None:
        """Refuse to seed a retry whose copied Approval cannot authorize it.

        An Approval is a single-use execution authorization, so a retry is not
        entitled to the one its parent already spent. Checking here rather than
        at authorize time means a doomed PENDING Execution is never created.

        The Approval domain object carries none of the authorization columns
        (no consumption, supersession, provenance or policy binding), so the
        canonical verifier is used instead of re-deriving those checks from a
        reconstructed record.
        """
        decision = domain_store.load_decision(self._conn, previous.decision_id)
        if decision is None:
            raise ReauthorizationRequiredError(
                f"decision {previous.decision_id!r} is unavailable; reauthorization required"
            )
        if authorization_disposition(decision) != AuthorizationDisposition.ESCALATE:
            return
        if previous.approval_id is None:
            raise ReauthorizationRequiredError(
                "the original execution carries no Approval; obtain a new "
                "Decision and Approval before retrying"
            )
        if not active_policy_version:
            # Fails closed: policy binding cannot be verified without the active
            # version, and an unverifiable approval must not seed a retry.
            raise ReauthorizationRequiredError(
                "the active policy version is required to reuse an Approval for "
                "a retry; obtain a new Decision and Approval before retrying"
            )
        # Imported here, not at module scope: voscus.approvals.authorization
        # imports voscus.db.serialization, which executes the voscus.db package
        # __init__, which imports this module. A module-level import would make
        # that cycle load-order dependent — it happens to resolve when voscus.db
        # is imported first and raises ImportError when the approvals module is.
        # This call sits behind an ESCALATE branch, so it is not on any hot path.
        # pylint: disable-next=import-outside-toplevel
        from voscus.approvals.authorization import (
            ApprovalAuthorizationError,
            verify_approval_is_authorizable,
        )
        try:
            verify_approval_is_authorizable(
                self._conn,
                approval_id=previous.approval_id,
                decision_id=previous.decision_id,
                action_id=previous.action_id,
                active_policy_version=active_policy_version,
                now=now,
            )
        except ApprovalAuthorizationError as exc:
            raise ReauthorizationRequiredError(
                f"the original Approval can no longer authorize an execution "
                f"({exc.code}); obtain a new Decision and Approval before retrying"
            ) from exc

    def _with_changes(self, current: Execution, **changes: Any) -> Execution:
        """Return a validated Execution equal to current with field changes applied."""
        data = current.to_dict()
        for key, value in changes.items():
            if key == "status":
                data[key] = value.value if isinstance(value, ExecutionStatus) else value
            elif key in ("observed_effects", "result_summary", "result_reference",
                         "failure_code", "failure_summary", "cancellation_reason"):
                data[key] = value if value is None else (
                    dict(value) if key == "observed_effects" else value
                )
            elif isinstance(value, datetime):
                data[key] = value.isoformat()
            else:
                data[key] = value
        return Execution.from_dict(data)

    def _persist_transition(  # pylint: disable=too-many-arguments
        self, current: Execution, target: Execution, *, actor: str,
        request_id: str | None, evidence: Mapping[str, Any] | None = None,
        event_type: str = "execution_transitioned",
        lease: ExecutionLease | None = None, now: datetime | None = None,
    ) -> Execution:
        try:
            validate_transition(current.status, target.status)
        except ExecutionTransitionError:
            self._commit_rejection(current, target.status, actor=actor,
                                   request_id=request_id, reason_code="invalid_transition")
            raise
        updates = _diff_updates(current, target)
        if target.status in {
            ExecutionStatus.SUCCEEDED, ExecutionStatus.FAILED,
            ExecutionStatus.CANCELLED, ExecutionStatus.TIMED_OUT,
            ExecutionStatus.UNKNOWN,
        }:
            updates.update({"lease_owner": None, "lease_expires_at": None})
        try:
            with unit_of_work(self._conn):
                rowcount = domain_store.cas_update_execution_status(
                    self._conn, current.execution_id,
                    expected_status=current.status.value, updates=updates,
                    lease_owner=lease.lease_owner if lease else None,
                    fencing_token=lease.fencing_token if lease else None,
                    lease_valid_at=_aware(now or utc_now()).isoformat() if lease else None,
                )
                if rowcount == 0:
                    raise _StaleCas()
                self._audit(
                    target, previous=current.status, new=target.status,
                    event_type=event_type, actor=actor,
                    request_id=request_id, evidence=evidence,
                )
        except _StaleCas:
            if lease is not None:
                self._commit_rejection(
                    current, target.status, actor=actor, request_id=request_id,
                    reason_code="stale_execution_lease",
                )
                raise ExecutionLeaseFencedError(
                    "execution lease is stale, expired, or past its deadline"
                ) from None
            self._handle_stale(current, target.status, actor=actor, request_id=request_id)
        return target

    def _record_unresolved_reconciliation(  # pylint: disable=too-many-arguments
        self, current: Execution, *, evidence: Mapping[str, Any] | None,
        actor: str, request_id: str | None, now: datetime,
    ) -> Execution:
        """UNKNOWN stays UNKNOWN: update last_reconciliation_attempt_at only and
        append execution_reconciliation_attempted (not a matrix transition)."""
        target = self._with_changes(current, last_reconciliation_attempt_at=now)
        try:
            with unit_of_work(self._conn):
                rowcount = domain_store.cas_update_execution_status(
                    self._conn, current.execution_id,
                    expected_status=ExecutionStatus.UNKNOWN.value,
                    updates={
                        "status": ExecutionStatus.UNKNOWN.value,
                        "last_reconciliation_attempt_at": now.isoformat(),
                    },
                )
                if rowcount == 0:
                    raise _StaleCas()
                self._audit(
                    target, previous=current.status, new=current.status,
                    event_type="execution_reconciliation_attempted", actor=actor,
                    request_id=request_id, evidence=evidence,
                )
        except _StaleCas:
            self._handle_stale(current, ExecutionStatus.UNKNOWN, actor=actor, request_id=request_id)
        return target

    def _handle_stale(
        self, current: Execution, target_status: ExecutionStatus, *, actor: str,
        request_id: str | None,
    ) -> None:
        """After a zero-row CAS: distinguish a missing execution from a stale one,
        auditing a committed rejection for the stale case before raising."""
        latest = domain_store.load_execution(self._conn, current.execution_id)
        if latest is None:
            raise ExecutionNotFoundError(
                f"execution {current.execution_id!r} disappeared during transition"
            ) from None
        self._commit_rejection(latest, target_status, actor=actor,
                               request_id=request_id, reason_code="stale_state")
        raise ExecutionStaleStateError(
            f"execution {current.execution_id!r} is no longer {current.status.value!r} "
            f"(now {latest.status.value!r}); transition rejected"
        ) from None

    def _commit_rejection(  # pylint: disable=too-many-arguments
        self, execution: Execution, attempted: ExecutionStatus, *, actor: str,
        request_id: str | None, reason_code: str,
    ) -> None:
        """Append an execution_transition_rejected event in its own committed
        transaction so the rejection survives even though the caller then raises."""
        with unit_of_work(self._conn):
            self._audit(
                execution, previous=execution.status, new=attempted,
                event_type="execution_transition_rejected", actor=actor,
                request_id=request_id, reason_code=reason_code,
            )

    def _audit(  # pylint: disable=too-many-arguments
        self, execution: Execution, *, previous: ExecutionStatus | None,
        new: ExecutionStatus | None, event_type: str, actor: str,
        request_id: str | None, reason_code: str | None = None,
        evidence: Mapping[str, Any] | None = None,
    ) -> None:
        metadata: dict[str, Any] = {
            "audit_schema_version": _AUDIT_SCHEMA_VERSION,
            "execution_id": execution.execution_id,
            "previous_status": previous.value if previous is not None else None,
            "new_status": new.value if new is not None else None,
            "request_id": request_id,
            "attempt_number": execution.attempt_number,
            "actor": actor,
            "reason_code": reason_code,
        }
        if evidence is not None:
            metadata["reconciliation_evidence"] = dict(evidence)
        append_audit_event(
            self._conn,
            action_id=execution.action_id,
            decision_id=execution.decision_id,
            escalation_id=execution.approval_id,
            # First-class linkage (migration 016). The execution identifier was
            # previously only inside metadata_json, which cannot be joined or
            # indexed — the audit's "weak audit linkage" finding. It is retained
            # in metadata too so historical readers keep working.
            execution_id=execution.execution_id,
            event_type=event_type,
            actor_type="system",
            actor_id=actor,
            metadata=metadata,
        )


def _coerce_status(value: ExecutionStatus | str) -> ExecutionStatus:
    if isinstance(value, ExecutionStatus):
        return value
    try:
        return ExecutionStatus(value)
    except ValueError as exc:
        raise ExecutionTransitionError(f"invalid execution status {value!r}") from exc


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _parse_optional_ts(value: str | None) -> datetime | None:
    if value is None:
        return None
    return _aware(datetime.fromisoformat(value.replace("Z", "+00:00")))


def _lease_from_row(row) -> ExecutionLease:
    expires = _parse_optional_ts(row["lease_expires_at"])
    deadline = _parse_optional_ts(row["execution_deadline_at"])
    owner = row["lease_owner"]
    if expires is None or deadline is None or not owner:
        raise ExecutionLeaseFencedError("execution lease state is incomplete")
    return ExecutionLease(
        execution_id=row["execution_id"], lease_owner=owner,
        fencing_token=row["fencing_token"], lease_expires_at=expires,
        execution_deadline_at=deadline,
    )


def _diff_updates(current: Execution, target: Execution) -> dict[str, Any]:
    """Column updates for the CAS: changed transition fields, always incl. status.

    observed_effects is serialized into the observed_effects_json column; every
    other transition field is a same-named column carrying its serialized value.
    """
    cur, tgt = current.to_dict(), target.to_dict()
    updates: dict[str, Any] = {}
    for field_name in _TRANSITION_FIELDS:
        if cur[field_name] == tgt[field_name]:
            continue
        if field_name == "observed_effects":
            updates["observed_effects_json"] = (
                dumps_json(tgt[field_name]) if tgt[field_name] is not None else None
            )
        else:
            updates[field_name] = tgt[field_name]
    updates["status"] = tgt["status"]
    return updates
