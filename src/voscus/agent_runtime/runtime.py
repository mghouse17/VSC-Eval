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
import hashlib
import json
from typing import Any, Callable
from uuid import uuid4

from voscus.approvals.authorization import (
    ApprovalPolicyMismatchError,
    assert_action_matches_approved,
    load_approval_binding,
    recover_consumed_approval,
    verify_approval_is_authorizable,
)
from voscus.capabilities import ActorIdentity
from voscus.db.operation_ledger import (
    ClaimResult,
    LedgerRow,
    LedgerStatus,
    claim as ledger_claim,
    heartbeat as ledger_heartbeat,
    release as ledger_release,
    safe_outcome_envelope,
    transition as ledger_transition,
)
from voscus.db.txn import immediate_transaction, owned_transaction
from voscus.db.execution_service import ExecutionLease, ExecutionService
from voscus.db.errors import ExecutionLeaseFencedError
from voscus.db.lease_heartbeat import (
    ConnectionFactory,
    LeaseHeartbeat,
    connection_factory_for,
)
from voscus.db.service import DatabaseService
from voscus.db import domain_store
from voscus.db.store import append_audit_event
from voscus.domain_model.enums import ExecutionStatus
from voscus.engine.types import FinalDecision
from voscus.retry_safe import claim_execution, claim_execution_with_approval
from voscus.retry_safe.errors import ExecutionReplayConflictError
from voscus.retry_safe.models import (
    ApprovalClaimRequest,
    ExecutionClaimRequest,
    RetryPolicy,
)
from voscus.agent_runtime.approval_waiter import ApprovalWaiter
from voscus.agent_runtime.connectors import RuntimeConnector
from voscus.agent_runtime.errors import (
    ApprovalNotRequiredError,
    ApprovalPendingError,
    ExecutionBlockedError,
    OperationInProgressError,
    OperationKeyRequiredError,
    OperationOutcomeUnknownError,
)
from voscus.agent_runtime.models import (
    AgentActionResult,
    EvaluatedStage,
    RuntimeContext,
)

__all__ = ["AgentRuntime"]

_EXECUTOR_TYPE = "agent_runtime"

# Decisions for which an approval_id is meaningful. ALLOW and WARN need no
# authority beyond the engine's own capability, so presenting one is a
# contradiction rather than a stronger request.
_NEEDS_AUTHORITY = frozenset({FinalDecision.BLOCK, FinalDecision.ESCALATE})


def _require_policy_version(evaluation: Any) -> str:
    """The active policy version, or refuse.

    ``getattr(..., None)`` here would hand ``consume_approval_for_execution`` a
    None and — before the fail-closed fix — silently skip policy binding
    altogether. If the evaluation cannot say which policy produced it, the
    approval cannot be bound to one and must not authorize anything.
    """
    version = getattr(getattr(evaluation, "decision_result", None),
                      "policy_version", None)
    if not version:
        raise ApprovalPolicyMismatchError(
            "the evaluation records no policy version, so the approval cannot "
            "be bound to a policy"
        )
    return str(version)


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


class AgentRuntime:  # pylint: disable=too-many-instance-attributes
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
        heartbeat_interval_seconds: float = 60.0,
        heartbeat_lease_seconds: int = 300,
        heartbeat_connection_factory: ConnectionFactory | None = None,
        retry_policy: RetryPolicy,
    ) -> None:
        self._db = db_service
        self._executions = execution_service
        self._conn: sqlite3.Connection = execution_service.connection
        self._executor_id = executor_id
        # Required, never defaulted: an implicit default would silently diverge
        # from a tuned deployment, and reading configuration here would put a
        # secret-materializing import back on the retry path.
        self._retry_policy = retry_policy
        self._approval_timeout = approval_timeout
        self._approval_poll_interval = approval_poll_interval
        self._waiter = waiter or ApprovalWaiter(self._conn)
        self._heartbeat_interval = heartbeat_interval_seconds
        self._heartbeat_lease_seconds = heartbeat_lease_seconds
        self._heartbeat_factory = (
            heartbeat_connection_factory or connection_factory_for(self._conn)
        )

    def execute(  # pylint: disable=too-many-locals,too-many-arguments,too-many-branches,too-many-statements
        self,
        connector: RuntimeConnector,
        request: Any,
        context: RuntimeContext,
        *,
        operation_key: str,
        approval_id: str | None = None,
        wait_for_approval: bool = True,
        on_evaluated: Callable[[EvaluatedStage], None] | None = None,
    ) -> AgentActionResult:
        """Run one guarded operation through the full governed lifecycle.

        ``approval_id`` resumes an operation that previously escalated. The
        request is re-assessed and re-evaluated from scratch — state may have
        moved, and a BLOCK now still blocks — but the execution is claimed
        against the decision the approval is bound to, and the rebuilt action
        must match the one that was approved.

        ``wait_for_approval=False`` makes ESCALATE non-blocking: instead of
        waiting out ``approval_timeout``, it raises
        :class:`ApprovalPendingError` carrying the persisted ``approval_id``.

        ``on_evaluated`` is called once, after the decision is known and before
        it is acted on, for connector-level audit. It runs on every path,
        including the two that raise. It is not a hook for changing the
        decision, and an exception from it aborts the operation before any side
        effect — an unauditable attempt does not proceed.
        """
        if not isinstance(operation_key, str) or not operation_key.strip():
            raise OperationKeyRequiredError()
        actor = context.actor
        request_id = f"req_{uuid4()}"

        # Claim BEFORE stateful preflight: a completed mutation changes the very
        # state preflight observes, so replay must be recognized first.
        mutation = bool(getattr(connector, "is_mutation", lambda _request: True)(request))
        # Read-only operations deliberately do not persist replay envelopes: a
        # filesystem read result may contain sensitive bytes. Give each such
        # execution a fresh internal key so a caller's stable outer key cannot
        # conflict with the newly persisted Action/Decision on restart.
        execution_operation_key = operation_key if mutation else request_id
        claim_result: ClaimResult | None = None
        ledger: LedgerRow | None = None
        if mutation:
            fingerprint_fn = getattr(connector, "outer_request_fingerprint", None)
            if fingerprint_fn is None and hasattr(connector, "_inner"):
                inner = getattr(connector, "_inner")
                fingerprint_fn = getattr(
                    inner, "outer_request_fingerprint", None
                )
            if fingerprint_fn is None:
                raise OperationKeyRequiredError(
                    detail="connector has no preflight-independent request digest"
                )
            connector_fingerprint = str(fingerprint_fn(request))
            if any((context.project_id, context.session_id, context.run_id)):
                outer_fingerprint = hashlib.sha256(json.dumps(
                    {
                        "connector_fingerprint": connector_fingerprint,
                        "project_id": context.project_id,
                        "session_id": context.session_id,
                        "run_id": context.run_id,
                    },
                    sort_keys=True, separators=(",", ":"),
                ).encode("utf-8")).hexdigest()
            else:
                outer_fingerprint = connector_fingerprint
            with owned_transaction(self._conn):
                claim_result = ledger_claim(
                    self._conn, principal_id=actor.actor_id,
                    project_id=getattr(context, "project_id", None),
                    operation=f"agent_runtime:{connector.name}",
                    idempotency_key=operation_key.strip(),
                    request_fingerprint=outer_fingerprint,
                    request_digest=outer_fingerprint,
                    actor_id=actor.actor_id, resource=connector.name,
                    lease_owner=f"{self._executor_id}:{request_id}",
                    lease_seconds=self._heartbeat_lease_seconds,
                )
                if claim_result.owned:
                    self._append_ledger_event(
                        "operation_ledger_resumed" if claim_result.resumed
                        else "operation_ledger_claimed",
                        claim_result.row,
                    )
            if not claim_result.owned:
                return self._resolve_non_owner(connector, claim_result)
            ledger = claim_result.row
        # --- request + persist the decision (before any side effect) ---
        try:
            assessment = connector.assess(request, actor)
        except BaseException:
            self._release_ledger(ledger)
            raise
        action, evaluation = connector.build_and_evaluate(assessment)
        decision = evaluation.decision_result.decision
        if approval_id is not None and decision not in _NEEDS_AUTHORITY:
            # Checked before the binding, because it is the more actionable
            # answer: the caller is holding an approval for something that does
            # not require one. There is no decision_id yet — nothing has been
            # persisted, and nothing will be.
            self._release_ledger(ledger)
            raise ApprovalNotRequiredError(
                decision=decision.value, approval_id=approval_id
            )
        try:
            action_id, decision_id, escalation_id = self._identify_for_ledger(
                action, evaluation, approval_id=approval_id, request_id=request_id,
                ledger=ledger, context=context,
            )
            if ledger is not None and ledger.status == LedgerStatus.CLAIMED:
                with owned_transaction(self._conn):
                    ledger = ledger_transition(
                        self._conn, ledger, to_status=LedgerStatus.EVALUATED,
                        expected_fencing_token=ledger.fencing_token,
                        policy_outcome=decision.value, action_id=action_id,
                        decision_id=decision_id, approval_id=escalation_id,
                    )
        except BaseException:
            self._release_ledger(ledger)
            raise

        if on_evaluated is not None:
            try:
                on_evaluated(EvaluatedStage(
                    assessment=assessment, evaluation=evaluation, action_id=action_id,
                    decision_id=decision_id, decision=decision.value,
                    resumed=approval_id is not None,
                ))
            except BaseException:
                self._release_ledger(ledger)
                raise

        # --- respect the decision ---
        if decision is FinalDecision.BLOCK:
            if ledger is not None:
                with owned_transaction(self._conn):
                    blocked_row = ledger_transition(
                        self._conn, ledger, to_status=LedgerStatus.RESPONDED,
                        expected_fencing_token=ledger.fencing_token,
                        outcome_envelope=safe_outcome_envelope(
                            kind="error", error_code="execution_blocked",
                            error_class="ExecutionBlockedError", action_id=action_id,
                            decision_id=decision_id, policy_outcome="BLOCK",
                        ),
                    )
                    self._append_ledger_event(
                        "operation_ledger_responded", blocked_row
                    )
            raise ExecutionBlockedError(
                decision="BLOCK", action_id=action_id, decision_id=decision_id,
                assessment=assessment,
            )
        if decision is FinalDecision.ESCALATE:
            if ledger is not None and ledger.status == LedgerStatus.EVALUATED:
                with owned_transaction(self._conn):
                    ledger = ledger_transition(
                        self._conn, ledger, to_status=LedgerStatus.AWAITING_APPROVAL,
                        expected_fencing_token=ledger.fencing_token,
                        approval_id=approval_id or escalation_id,
                        policy_outcome=decision.value,
                    )
            try:
                approval_id = self._settle_approval(
                    approval_id or escalation_id, resumed=approval_id is not None,
                    wait=wait_for_approval, assessment=assessment,
                    action_id=action_id, decision_id=decision_id,
                )
            except BaseException:
                self._release_ledger(ledger)
                raise
            if ledger is not None and ledger.status == LedgerStatus.AWAITING_APPROVAL:
                with owned_transaction(self._conn):
                    ledger = ledger_transition(
                        self._conn, ledger, to_status=LedgerStatus.APPROVED,
                        expected_fencing_token=ledger.fencing_token,
                        approval_outcome="approved", approval_id=approval_id,
                    )
            try:
                execution_id, capability = self._claim_with_approval(
                    connector, assessment, evaluation, actor, context,
                    action_id=action_id, decision_id=decision_id,
                    approval_id=approval_id, request_id=request_id,
                    operation_key=execution_operation_key,
                )
            except BaseException:
                self._release_ledger(ledger)
                raise
        else:  # ALLOW / WARN — rejected above if an approval_id was presented
            try:
                capability = connector.issue_engine_capability(
                    assessment, evaluation, action_id=action_id, decision_id=decision_id
                )
                execution_id = self._claim_execution(
                    connector, capability, actor, context,
                    action_id=action_id, decision_id=decision_id,
                    approval_id=None, request_id=request_id,
                    operation_key=execution_operation_key,
                )
            except BaseException:
                self._release_ledger(ledger)
                raise
        if ledger is not None:
            try:
                with owned_transaction(self._conn):
                    ledger = ledger_transition(
                        self._conn, ledger, to_status=LedgerStatus.EXECUTION_CLAIMED,
                        expected_fencing_token=ledger.fencing_token,
                        execution_id=execution_id,
                    )
            except BaseException:
                self._release_ledger(ledger)
                raise
        capability_id, _operation_id = connector.capability_ids(capability)
        with owned_transaction(self._conn):
            execution_lease = self._executions.claim_execution(
                execution_id, lease_owner=f"{self._executor_id}:{request_id}",
                lease_seconds=self._heartbeat_lease_seconds,
            )
            self._executions.start_execution(
                execution_id, actor=actor.actor_id, request_id=request_id,
                lease=execution_lease,
            )
            if ledger is not None:
                ledger = ledger_transition(
                    self._conn, ledger, to_status=LedgerStatus.EXECUTING,
                    expected_fencing_token=ledger.fencing_token,
                    execution_id=execution_id,
                )

        # --- execute + exception-safe reporting (M2) ---
        status = self._run_and_report(
            connector, request, capability, actor, execution_id, request_id,
            ledger=ledger, execution_lease=execution_lease,
        )
        result = status.result
        return AgentActionResult(
            connector=connector.name, decision=decision.value, request_id=request_id,
            action_id=action_id, decision_id=decision_id, approval_id=approval_id,
            execution_id=execution_id, capability_id=capability_id,
            execution_status=status.status,
            warnings=tuple(evaluation.decision_result.reasons), connector_result=result,
        )

    def _identify_for_ledger(  # pylint: disable=too-many-arguments
        self, action: Any, evaluation: Any, *, approval_id: str | None,
        request_id: str, ledger: LedgerRow | None, context: RuntimeContext,
    ) -> tuple[str, str, str | None]:
        """Reuse pre-dispatch linkage after a fenced takeover; never duplicate it."""
        if ledger is None or ledger.status == LedgerStatus.CLAIMED:
            # ONE durability boundary for persist + audit + link. _identify
            # reaches persist_evaluation, whose inner unit_of_work defers to
            # this owner instead of committing (txn.py nesting composition), so
            # there is no committed state in which an Action carries
            # action_recorded evidence but no hierarchy. That guarantee is what
            # licenses having no success-side linkage audit event
            # (docs/phase2-scope.md 10.6 D9). Previously persist_evaluation
            # committed first and the links rode a later, unrelated commit.
            with immediate_transaction(self._conn):
                identified = self._identify(
                    action, evaluation, approval_id=approval_id, request_id=request_id
                )
                if approval_id is None and context.run_id is not None:
                    domain_store.link_action_hierarchy(
                        self._conn, identified[0], project_id=context.project_id,
                        session_id=context.session_id, run_id=context.run_id,
                    )
                    domain_store.link_decision_hierarchy(
                        self._conn, identified[1], project_id=context.project_id,
                        session_id=context.session_id, run_id=context.run_id,
                    )
            return identified
        if approval_id is not None:
            identified = self._identify(
                action, evaluation, approval_id=approval_id, request_id=request_id
            )
            if identified[:2] != (ledger.action_id, ledger.decision_id):
                raise OperationInProgressError(
                    detail="approval linkage differs from the outer operation"
                )
            return identified
        if ledger.action_id is None or ledger.decision_id is None:
            raise OperationInProgressError(detail="ledger linkage is incomplete")
        assert_action_matches_approved(self._conn, action_id=ledger.action_id, action=action)
        return ledger.action_id, ledger.decision_id, ledger.approval_id

    def _resolve_non_owner(
        self, connector: RuntimeConnector, result: ClaimResult,
    ) -> AgentActionResult:
        row = result.row
        if result.replayed and row.outcome_envelope is not None:
            with owned_transaction(self._conn):
                self._append_ledger_event("operation_ledger_replayed", row)
            envelope = row.outcome_envelope
            if envelope.get("kind") != "result":
                if envelope.get("error_code") == "execution_blocked":
                    raise ExecutionBlockedError(
                        decision=row.policy_outcome, action_id=row.action_id,
                        decision_id=row.decision_id,
                    )
                raise OperationInProgressError(detail="stored failure outcome")
            stored = dict(envelope.get("result") or {})
            replay = getattr(connector, "replay_result", None)
            if replay is None and hasattr(connector, "_inner"):
                replay = getattr(connector._inner, "replay_result", None)  # pylint: disable=protected-access
            connector_result = (
                replay(dict(stored.get("connector_result") or {}))
                if replay is not None else dict(stored.get("connector_result") or {})
            )
            return AgentActionResult(
                connector=connector.name,
                decision=str(row.policy_outcome or stored.get("decision") or ""),
                request_id=str(stored.get("request_id") or "(replayed)"),
                action_id=str(row.action_id or ""),
                decision_id=str(row.decision_id or ""), approval_id=row.approval_id,
                execution_id=str(row.execution_id or ""),
                capability_id=str(stored.get("capability_id") or ""),
                execution_status=ExecutionStatus(stored["execution_status"]),
                warnings=tuple(stored.get("warnings", ())),
                connector_result=connector_result,
            )
        if row.status == LedgerStatus.UNKNOWN:
            raise OperationOutcomeUnknownError(
                decision=row.policy_outcome, action_id=row.action_id,
                decision_id=row.decision_id, approval_id=row.approval_id,
            )
        raise OperationInProgressError(
            decision=row.policy_outcome, action_id=row.action_id,
            decision_id=row.decision_id, approval_id=row.approval_id,
        )

    def _release_ledger(self, ledger: LedgerRow | None) -> None:
        if ledger is None or ledger.is_terminal:
            return
        try:
            with owned_transaction(self._conn):
                ledger_release(
                    self._conn, ledger,
                    expected_fencing_token=ledger.fencing_token,
                )
                self._append_ledger_event("operation_ledger_released", ledger)
        except BaseException:  # pylint: disable=broad-exception-caught
            # Best-effort cleanup must not mask the initiating failure.
            pass

    def _append_ledger_event(self, event_type: str, row: LedgerRow) -> None:
        action_id = None if event_type == "operation_ledger_claimed" else row.action_id
        decision_id = None if event_type == "operation_ledger_claimed" else row.decision_id
        approval_id = None if event_type == "operation_ledger_claimed" else row.approval_id
        execution_id = (
            row.execution_id
            if event_type != "operation_ledger_claimed"
            else None
        )
        append_audit_event(
            self._conn, event_type=event_type, actor_type="system",
            actor_id=self._executor_id, action_id=action_id,
            decision_id=decision_id, escalation_id=approval_id,
            execution_id=execution_id,
            metadata={
                "audit_schema_version": "1.0", "operation": row.operation,
                "operation_key_sha256": hashlib.sha256(
                    row.idempotency_key.encode("utf-8")
                ).hexdigest(),
                "project_scope": row.project_id, "principal_id": row.principal_id,
                "status": row.status, "fencing_token": row.fencing_token,
                "attempt_count": row.attempt_count,
            },
        )

    def _identify(
        self, action: Any, evaluation: Any, *, approval_id: str | None, request_id: str
    ) -> tuple[str, str, str | None]:
        """Return (action_id, decision_id, escalation_id) for this attempt.

        A fresh attempt persists the evaluation. A RESUME does not: the approval
        is bound to one decision, and persisting a second one would leave the
        approval authorizing a decision that is not the one being executed. The
        rebuilt action is checked against the approved row instead, so the
        resumed request cannot be a different operation wearing the same
        approval.
        """
        if approval_id is None:
            return self._db.persist_evaluation(action, evaluation, request_id)
        binding = load_approval_binding(self._conn, approval_id)
        assert_action_matches_approved(
            self._conn, action_id=binding.action_id, action=action
        )
        # Advisory, for a precise error before anything is claimed. The CAS
        # inside the claim transaction is still what decides.
        #
        # A consumed approval is NOT automatically a dead end here. If the
        # previous attempt crashed between committing the consumption and
        # minting the capability, this resume is the recovery, and the advisory
        # check would refuse it with "already consumed" before
        # _claim_with_approval ever got the chance to re-issue.
        #
        # recover_consumed_approval returns None when the approval was never
        # consumed, a token when the crash window applies, and raises the
        # precise reason when it is consumed but unrecoverable. So deferring to
        # it for the consumed case loosens nothing: it applies binding,
        # provenance and policy exactly as the advisory check does, plus the
        # execution-status gate the advisory check has no notion of. This is a
        # read; the claim path repeats it inside its own transaction, which is
        # what actually decides.
        policy_version = _require_policy_version(evaluation)
        if recover_consumed_approval(
            self._conn, approval_id=approval_id, decision_id=binding.decision_id,
            action_id=binding.action_id, active_policy_version=policy_version,
        ) is None:
            verify_approval_is_authorizable(
                self._conn, approval_id=approval_id, decision_id=binding.decision_id,
                action_id=binding.action_id, active_policy_version=policy_version,
            )
        return binding.action_id, binding.decision_id, approval_id

    def _settle_approval(  # pylint: disable=too-many-arguments
        self, approval_id: str, *, resumed: bool, wait: bool,
        assessment: Any, action_id: str, decision_id: str,
    ) -> str:
        """Return the approval id to spend, waiting for it only when asked to.

        A resumed operation never waits — the caller already holds a resolved
        approval, and ``consume_approval_for_execution`` refuses one that is not
        approved. A fresh escalation either waits for a PERSISTED terminal
        approval (rejected/cancelled/expired raise; nothing here can
        manufacture an approver) or reports that approval is required.
        """
        if resumed:
            return approval_id
        if not wait:
            raise ApprovalPendingError(
                decision="ESCALATE", action_id=action_id, decision_id=decision_id,
                approval_id=approval_id, assessment=assessment,
            )
        self._waiter.wait(
            approval_id, timeout=self._approval_timeout,
            poll_interval=self._approval_poll_interval,
        )
        return approval_id

    def _claim_request(  # pylint: disable=too-many-arguments
        self, connector: RuntimeConnector, capability: Any, actor: ActorIdentity,
        context: RuntimeContext, *, action_id: str, decision_id: str,
        approval_id: str | None, request_id: str, operation_key: str,
    ) -> ExecutionClaimRequest:
        """Resolve the connector and capability to scalars for the claim boundary.

        This is the whole of the adapter: everything behaviour-bearing —
        connector, capability, actor, context — is reduced to identifiers HERE,
        outside any retry, so nothing reachable from a retried attempt can
        dispatch. ``capability_ids`` is a polymorphic call into connector
        implementations, which is precisely why it must not happen inside the
        retried transaction.
        """
        capability_id, operation_id = connector.capability_ids(capability)
        return ExecutionClaimRequest(
            action_id=action_id, decision_id=decision_id, approval_id=approval_id,
            executor_type=_EXECUTOR_TYPE, executor_id=self._executor_id,
            request_id=request_id, operation_key=operation_key,
            connector_name=connector.name, capability_id=capability_id,
            operation_id=operation_id, actor_id=actor.actor_id,
            session_id=context.session_id, run_id=context.run_id,
            project_id=getattr(context, "project_id", None),
        )

    def _claim_execution(  # pylint: disable=too-many-arguments
        self, connector: RuntimeConnector, capability: Any, actor: ActorIdentity,
        context: RuntimeContext, *, action_id: str, decision_id: str,
        approval_id: str | None, request_id: str, operation_key: str,
    ) -> str:
        """Create and authorize the execution row. Returns its id.

        The non-retried path. It shares ``claim_execution`` with the retried
        approval path, so metadata, replay handling and authorization ordering
        cannot drift between the two.
        """
        request = self._claim_request(
            connector, capability, actor, context, action_id=action_id,
            decision_id=decision_id, approval_id=approval_id,
            request_id=request_id, operation_key=operation_key,
        )
        try:
            return claim_execution(self._conn, request).execution_id
        except ExecutionReplayConflictError as exc:
            raise OperationInProgressError(detail=str(exc)) from exc

    def _claim_with_approval(  # pylint: disable=too-many-arguments,too-many-locals
        self, connector: RuntimeConnector, assessment: Any, evaluation: Any,
        actor: ActorIdentity, context: RuntimeContext, *, action_id: str,
        decision_id: str, approval_id: str, request_id: str, operation_key: str,
    ) -> tuple[str, Any]:
        """Consume the approval atomically with the execution claim (Gate 1 item 3).

        ORDER IS LOAD-BEARING:

            create execution -> consume approval -> authorize execution

        Creation is FIRST because ``escalations.authorization_execution_id`` has
        a foreign key to ``executions``: the execution row must exist before
        consumption can name it. Consumption is then BEFORE the transition, so
        migration 030's trigger can verify the binding at the moment the status
        becomes ``authorized`` — a database-level defense cannot check a row that
        has not been written yet. All three run in ONE transaction, so an
        approval is never spent without an execution and never re-spendable
        after one.

        The capability is minted only AFTER that transaction commits, bound to a
        capability id generated up front and stamped during consumption. Minting
        earlier would leave a live capability in the registry when consumption
        rolled back.
        """
        capability_id = f"cap_{uuid4()}"
        # Resolved before the transaction opens, and refuses rather than
        # returning None: an approval that cannot be bound to a policy must not
        # authorize anything.
        policy_version = _require_policy_version(evaluation)

        # Crash-window recovery, BEFORE attempting a fresh claim. If a previous
        # attempt committed the consumption and the execution claim but died
        # before minting the capability, the single-use CAS would refuse every
        # retry and the operation would be stuck with its authority already
        # spent. Re-issuing is permitted only while that execution is still
        # `authorized` — never started, so nothing dispatched.
        recovered = recover_consumed_approval(
            self._conn, approval_id=approval_id, decision_id=decision_id,
            action_id=action_id, active_policy_version=policy_version,
        )
        if recovered is not None:
            consumed, execution_id = recovered
            with owned_transaction(self._conn):
                append_audit_event(
                    self._conn,
                    # NOT approval_authorization_consumed: that already fired
                    # for this approval on the attempt that crashed, and
                    # emitting it twice would make one consumption read as two.
                    event_type="approval_capability_reissued",
                    actor_type="system", actor_id=self._executor_id,
                    action_id=action_id, decision_id=decision_id,
                    escalation_id=approval_id, execution_id=execution_id,
                    metadata={"audit_schema_version": "1.0",
                              **consumed.audit_summary()},
                )
            return execution_id, connector.issue_approver_capability(
                assessment, evaluation, action_id=action_id,
                decision_id=decision_id, consumed_approval=consumed,
            )

        # Everything behaviour-bearing is resolved to scalars BEFORE the retry.
        # The retried region can then see only inert data and the connection.
        claim_request = ApprovalClaimRequest(
            execution=self._claim_request(
                connector, _PendingCapabilityIds(capability_id), actor, context,
                action_id=action_id, decision_id=decision_id,
                approval_id=approval_id, request_id=request_id,
                operation_key=operation_key,
            ),
            active_policy_version=policy_version,
        )
        try:
            claim = claim_execution_with_approval(
                self._conn, claim_request, self._retry_policy
            )
        except ExecutionReplayConflictError as exc:
            raise OperationInProgressError(detail=str(exc)) from exc

        # Minted only after that transaction COMMITTED: a capability created
        # earlier would survive a rolled-back consumption.
        capability = connector.issue_approver_capability(
            assessment, evaluation, action_id=action_id,
            decision_id=decision_id, consumed_approval=claim.consumed,
        )
        return claim.execution_id, capability

    def _run_and_report(  # pylint: disable=too-many-arguments
        self, connector: RuntimeConnector, request: Any, capability: Any,
        actor: ActorIdentity, execution_id: str, request_id: str,
        *, ledger: LedgerRow | None, execution_lease: ExecutionLease,
    ) -> "_Reported":
        heartbeat = self._begin_execution_heartbeat(execution_lease, ledger)
        try:
            result = connector.execute(request, capability, actor, self._conn)
        except BaseException:  # pylint: disable=broad-exception-caught
            if heartbeat is not None:
                heartbeat.stop()
            # Once the execution claim is durable, an exception cannot prove
            # the provider did not mutate. Quarantine it; never redispatch.
            self._persist_unknown(
                execution_id, "connector_exception_after_execution_claim",
                actor=actor, request_id=request_id, ledger=ledger,
            )
            raise
        if heartbeat is not None:
            heartbeat.stop()
            if heartbeat.failure is not None:
                self._persist_unknown(
                    execution_id, "execution_heartbeat_failed_after_dispatch",
                    actor=actor, request_id=request_id, ledger=ledger,
                )
                raise ExecutionLeaseFencedError(
                    "execution heartbeat failed while connector work was active"
                ) from heartbeat.failure
        status = connector.outcome(result)
        try:
            with owned_transaction(self._conn):
                self._report_terminal(
                    execution_id, status, connector.name, actor, request_id,
                    execution_lease,
                )
                if ledger is not None:
                    terminal = {
                        ExecutionStatus.SUCCEEDED: LedgerStatus.SUCCEEDED,
                        ExecutionStatus.FAILED: LedgerStatus.FAILED,
                    }.get(status, LedgerStatus.UNKNOWN)
                    stored = {
                        "request_id": request_id,
                        "decision": ledger.policy_outcome,
                        "capability_id": connector.capability_ids(capability)[0],
                        "execution_status": status.value,
                        "warnings": list(getattr(result, "warnings", ())),
                        "connector_result": self._safe_connector_result(
                            connector, result
                        ),
                    }
                    terminal_row = ledger_transition(
                        self._conn, ledger, to_status=terminal,
                        expected_fencing_token=ledger.fencing_token,
                        execution_id=execution_id,
                        outcome_envelope=(safe_outcome_envelope(
                            kind="result", result=stored,
                            action_id=ledger.action_id,
                            decision_id=ledger.decision_id,
                            approval_id=ledger.approval_id,
                            execution_id=execution_id,
                            policy_outcome=ledger.policy_outcome,
                        ) if terminal != LedgerStatus.UNKNOWN else None),
                    )
                    self._append_ledger_event(
                        "operation_ledger_responded", terminal_row
                    )
        except Exception:  # pylint: disable=broad-except
            self._persist_unknown(
                execution_id, "report_failed_after_op_success",
                actor=actor, request_id=request_id, ledger=ledger,
            )
            return _Reported(ExecutionStatus.UNKNOWN, result)
        return _Reported(status, result)

    def _begin_execution_heartbeat(
        self, lease: ExecutionLease, ledger: LedgerRow | None,
    ) -> LeaseHeartbeat | None:
        """Renew execution and outer-ledger ownership during synchronous dispatch."""
        if self._heartbeat_factory is None:
            return None

        def _beat(conn: sqlite3.Connection) -> None:
            ExecutionService(conn).heartbeat_execution(
                lease, lease_seconds=self._heartbeat_lease_seconds,
            )
            if ledger is not None:
                with conn:
                    ledger_heartbeat(
                        conn, ledger, expected_fencing_token=ledger.fencing_token,
                        lease_seconds=self._heartbeat_lease_seconds,
                    )

        heartbeat = LeaseHeartbeat(
            self._heartbeat_factory, _beat,
            interval_seconds=self._heartbeat_interval,
        )
        heartbeat.start()
        return heartbeat

    @staticmethod
    def _safe_connector_result(connector: RuntimeConnector, result: Any) -> dict[str, Any]:
        serializer = getattr(connector, "safe_result", None)
        if serializer is None and hasattr(connector, "_inner"):
            serializer = getattr(connector._inner, "safe_result", None)  # pylint: disable=protected-access
        if serializer is not None:
            return dict(serializer(result))
        if hasattr(result, "to_dict"):
            return dict(result.to_dict())
        raise TypeError("connector result has no safe durable representation")

    def _report_terminal(  # pylint: disable=too-many-arguments
        self, execution_id: str, status: ExecutionStatus, connector_name: str,
        actor: ActorIdentity, request_id: str, execution_lease: ExecutionLease,
    ) -> None:
        summary = f"{connector_name} {status.value}"
        if status is ExecutionStatus.SUCCEEDED:
            self._executions.complete_execution(
                execution_id, result_summary=summary, actor=actor.actor_id,
                request_id=request_id, lease=execution_lease,
            )
        elif status is ExecutionStatus.TIMED_OUT:
            self._executions.mark_execution_timed_out(
                execution_id, actor=actor.actor_id, request_id=request_id,
                lease=execution_lease,
            )
        elif status is ExecutionStatus.UNKNOWN:
            self._executions.mark_execution_unknown(
                execution_id, actor=actor.actor_id, request_id=request_id,
                lease=execution_lease,
            )
        else:
            self._executions.fail_execution(
                execution_id, failure_code="connector_reported_failure",
                failure_summary=summary, actor=actor.actor_id, request_id=request_id,
                lease=execution_lease,
            )

    def _safe_report(  # pylint: disable=too-many-arguments
        self, report: Callable[[], Any], execution_id: str, reason: str, *,
        actor: ActorIdentity, request_id: str,
    ) -> None:
        try:
            report()
        except Exception:  # pylint: disable=broad-except
            self._persist_unknown(
                execution_id, reason, actor=actor, request_id=request_id,
            )

    def _persist_unknown(  # pylint: disable=too-many-arguments
        self, execution_id: str, reason: str, *,
        actor: ActorIdentity, request_id: str, ledger: LedgerRow | None = None,
    ) -> None:
        """Persist dispatch ambiguity in a distinct recovery transaction.

        This method is called only after the normal terminal-report transaction
        failed.  It never retries or redispatches the connector operation.
        ``mark_execution_unknown`` owns both the state transition and its
        sanitized audit event, so a successful return is durable evidence that
        the execution is no longer misleadingly left at ``executing``.
        """
        try:
            with owned_transaction(self._conn):
                self._executions.mark_execution_unknown(
                    execution_id, actor=actor.actor_id, request_id=request_id,
                )
                if ledger is not None and ledger.status in {
                    LedgerStatus.EXECUTION_CLAIMED, LedgerStatus.EXECUTING,
                }:
                    ledger_transition(
                        self._conn, ledger, to_status=LedgerStatus.UNKNOWN,
                        expected_fencing_token=ledger.fencing_token,
                        execution_id=execution_id,
                        external_state_evidence={"reason": reason,
                                                 "connector": ledger.resource},
                    )
        except Exception:  # pylint: disable=broad-except
            self._reconcile_audit(execution_id, reason)
            return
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
