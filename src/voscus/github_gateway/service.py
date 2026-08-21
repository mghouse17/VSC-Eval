"""GitHubGateway — the governed coordinator + public facade (D8, D9, D14).

Follows the agent-runtime lifecycle semantics while adding gateway-level idempotency
(atomic ledger claim), real-result capture, and pre-forward revalidation. Reuses the
existing primitives (``persist_evaluation``, ``ExecutionService``, ``ApprovalWaiter``,
the audit chain) — agent_runtime is unchanged. BLOCK returns a typed result (no
execution, no capability); an approval denial raises; forwarded calls return the real
upstream outcome.
"""

from __future__ import annotations

import json
import hashlib
import re
import secrets
import sqlite3
from datetime import UTC, datetime
from typing import Any, Callable
from uuid import uuid4

from voscus.agent_runtime import (
    ApprovalWaiter,
    ApprovalPendingError,
    ExecutionCancelledError,
    ExecutionExpiredError,
    ExecutionRejectedError,
    ExecutionTimedOutError,
)
from voscus.approvals.authorization import (
    ApprovalPolicyMismatchError,
    ConsumedApproval,
    assert_action_matches_approved,
    recover_consumed_approval,
)
from voscus.capabilities import ActorIdentity
from voscus.db.execution_authorization import consume_and_authorize
from voscus.db.execution_service import ExecutionLease, ExecutionService
from voscus.db.domain_store import (
    link_action_hierarchy,
    link_decision_hierarchy,
    load_approval,
)
from voscus.db.lease_heartbeat import (
    ConnectionFactory,
    LeaseHeartbeat,
    connection_factory_for,
)
from voscus.db.operation_ledger import normalize_project_scope
from voscus.db.service import DatabaseService
from voscus.db.store import append_audit_event
from voscus.domain_model.enums import ActionOrigin
from voscus.db.txn import immediate_transaction, owned_transaction, unit_of_work
from voscus.domain_model.enums import ApprovalStatus, ExecutionStatus
from voscus.engine.orchestrator import EvaluationResult, evaluate_action
from voscus.engine.provenance import CONNECTOR_OBSERVED
from voscus.engine.types import FinalDecision
from voscus.policy_provider import PolicyProvider
from voscus.github_gateway import idempotency, preflight
from voscus.github_gateway.authorization import CapabilityRegistry, GitHubExecutionCapability
from voscus.github_gateway.auth import GitHubCredential
from voscus.github_gateway.client import GitHubClient
from voscus.github_gateway.config import GitHubGatewayConfig
from voscus.github_gateway.errors import (
    GitHubApiError,
    GitHubGatewayError,
    IdempotencyConflictError,
    ObservationUnavailableError,
)
from voscus.github_gateway.executor import GitHubExecutor
from voscus.github_gateway.fingerprint import ledger_fingerprint
from voscus.github_gateway.models import (
    CreatePullRequest,
    CreateRelease,
    DeleteBranch,
    GitHubGatewayResult,
    GitHubRequest,
    MergePullRequest,
    TriggerWorkflow,
    UpdatePullRequest,
    UpdateRepositoryContent,
)
from voscus.github_gateway.observations import message_digest
from voscus.github_gateway.policy import policy_digest
from voscus.github_gateway.preflight import GitHubAssessment
from voscus.github_gateway.responses import (
    ContentUpdateResult,
    PullRequestResult,
    WorkflowDispatchResult,
)
from voscus.transport import HttpTransport

__all__ = ["GitHubGateway"]

_EXECUTOR_TYPE = "github_gateway"
_VALID_ACTOR_TYPES = frozenset({"agent", "human", "system", "admin"})
_DENIALS = (
    ExecutionRejectedError, ExecutionExpiredError,
    ExecutionCancelledError, ExecutionTimedOutError,
)


def _audit_actor_type(actor: ActorIdentity) -> str:
    return actor.actor_type if actor.actor_type in _VALID_ACTOR_TYPES else "system"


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


_OBJECT_ID = re.compile(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}")

# The operations whose effect can carry a server-owned token, and the ledger
# correlation prefix each one writes before dispatch.
_CORRELATION_PREFIXES = {
    TriggerWorkflow: "workflow-correlation",
    UpdateRepositoryContent: "content-correlation",
}


def _safe_desired_state(  # pylint: disable=too-many-return-statements
    request: GitHubRequest, *, correlation_id: str | None = None,
    observed_head_sha: str | None = None,
) -> dict[str, Any]:
    """Return reconciliation hints without persisting authored or secret content.

    ``correlation_id`` is the server-minted operation correlation for the two
    operations that carry one. It is deliberately persisted: it is an
    attribution token, not a credential, and recovery cannot identify the
    operation's effect without it.
    """
    if isinstance(request, CreatePullRequest):
        return {
            "head": request.head, "base": request.base, "draft": request.draft,
            "expected_head_sha": request.expected_head_sha,
            "title_sha256": _text_digest(request.title),
            "body_sha256": _text_digest(request.body),
            "preflight_open_match_count": 0,
        }
    if isinstance(request, UpdatePullRequest):
        if observed_head_sha is None:
            raise AssertionError("pull-request update requires an observed head")
        return {
            "pull_number": request.pull_number,
            "expected_head_sha": observed_head_sha,
            "state": request.state,
            "base": request.base,
            "title_requested": request.title is not None,
            "body_requested": request.body is not None,
            "title_sha256": _text_digest(request.title),
            "body_sha256": _text_digest(request.body),
        }
    if isinstance(request, MergePullRequest):
        return {
            "pull_number": request.pull_number,
            "merge_method": request.merge_method,
            "expected_head_sha": request.expected_head_sha,
        }
    if isinstance(request, DeleteBranch):
        return {"branch": request.branch, "expected_sha": request.expected_sha}
    if isinstance(request, UpdateRepositoryContent):
        if correlation_id is None:
            raise AssertionError("content update requires server correlation")
        return {
            "path": request.path,
            "branch": request.branch,
            "expected_sha": request.expected_sha,
            "content_bytes": len(request.content),
            "content_sha256": hashlib.sha256(request.content).hexdigest(),
            "message_sha256": message_digest(request.message),
            "content_correlation_id": correlation_id,
        }
    if isinstance(request, TriggerWorkflow):
        if correlation_id is None:
            raise AssertionError("workflow dispatch requires server correlation")
        return {
            "workflow_id": request.workflow_id,
            "ref": request.ref,
            "input_names": sorted(request.inputs),
            "workflow_correlation_id": correlation_id,
        }
    if isinstance(request, CreateRelease):
        return {
            "tag_name": request.tag_name,
            "target_commitish": request.target_commitish,
            "draft": request.draft,
            "prerelease": request.prerelease,
        }
    raise AssertionError("unreachable request type")


def _text_digest(value: str | None) -> str | None:
    return hashlib.sha256(value.encode("utf-8")).hexdigest() if value is not None else None


def _external_correlation(forward: Any) -> str | None:
    """Extract a provider resource identity safe for later read verification.

    Each prefix is a distinct vocabulary that ``recovery.py`` parses separately;
    a parser for one must reject all the others. Where the provider hands back an
    identity for the effect itself — a workflow run, a commit — that identity is
    strictly better than the pre-dispatch correlation and replaces it.
    """
    normalized = forward.normalized
    if isinstance(normalized, PullRequestResult) and normalized.number:
        return f"pull:{normalized.number}"
    if (
        isinstance(normalized, WorkflowDispatchResult)
        and normalized.workflow_run_id
    ):
        return f"workflow-run:{normalized.workflow_run_id}"
    if isinstance(normalized, ContentUpdateResult) and _is_object_id(
        normalized.commit_sha
    ):
        return f"content-commit:{normalized.commit_sha}"
    return forward.response.request_id


def _is_object_id(value: Any) -> bool:
    return isinstance(value, str) and _OBJECT_ID.fullmatch(value) is not None


def _new_correlation() -> str:
    """One unguessable, server-owned token per correlated operation."""
    return f"vc_{secrets.token_hex(32)}"


class GitHubGateway:  # pylint: disable=too-many-instance-attributes
    """The exclusive, governed GitHub credential + API boundary."""

    def __init__(  # pylint: disable=too-many-arguments
        self,
        conn: sqlite3.Connection,
        credential: GitHubCredential,
        transport: HttpTransport,
        *,
        config: GitHubGatewayConfig | None = None,
        policy_provider: PolicyProvider | None = None,
        registry: CapabilityRegistry | None = None,
        waiter: ApprovalWaiter | None = None,
        clock: Callable[[], datetime] | None = None,
        executor_id: str = "github-gateway",
        approval_timeout: float = 300.0,
        approval_poll_interval: float = 2.0,
        heartbeat_interval_seconds: float = 60.0,
        heartbeat_lease_seconds: int = 300,
        heartbeat_connection_factory: ConnectionFactory | None = None,
    ) -> None:
        self._conn = conn
        self._config = config or GitHubGatewayConfig.from_config()
        self._client = GitHubClient(credential, transport, self._config)
        self._policy_provider = policy_provider or PolicyProvider.from_file(
            self._config.policy_path
        )
        self._clock = clock or (lambda: datetime.now(UTC))
        self._registry = registry or CapabilityRegistry(clock=self._clock)
        self._executor = GitHubExecutor(
            self._config, self._registry,
            active_policy_digest=lambda: policy_digest(self._policy_provider.get()),
        )
        self._db = DatabaseService(conn)
        self._executions = ExecutionService(conn)
        self._waiter = waiter or ApprovalWaiter(conn)
        self._executor_id = executor_id
        self._approval_timeout = approval_timeout
        self._approval_poll_interval = approval_poll_interval
        self._heartbeat_interval = heartbeat_interval_seconds
        self._heartbeat_lease_seconds = heartbeat_lease_seconds
        self._heartbeat_factory = (
            heartbeat_connection_factory or connection_factory_for(self._conn)
        )

    # ------------------------------------------------------------------ public
    def execute(  # pylint: disable=too-many-arguments
        self, request: GitHubRequest, *, actor: ActorIdentity, idempotency_key: str,
        project_id: str | None = None, wait_for_approval: bool = True,
        lifecycle_project_id: str | None = None,
        session_id: str | None = None, run_id: str | None = None,
    ) -> GitHubGatewayResult:
        """Run one typed GitHub operation through the governed gateway path."""
        if not idempotency_key or not idempotency_key.strip():
            raise GitHubGatewayError("an idempotency_key is required")
        request_id = f"req_{uuid4()}"
        ledger_fp = hashlib.sha256(json.dumps({
            "request": ledger_fingerprint(request),
            "lifecycle_project_id": lifecycle_project_id,
            "session_id": session_id,
            "run_id": run_id,
        }, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        repository = f"{request.owner}/{request.repository}"
        identity = idempotency.LedgerIdentity(
            actor.actor_id, normalize_project_scope(project_id), idempotency_key,
        )
        claimed = idempotency.claim(
            self._conn, identity=identity, request_fingerprint=ledger_fp,
            operation=request.operation.value, repository=repository,
            lease_owner=f"{self._executor_id}:{request_id}",
            lease_seconds=self._heartbeat_lease_seconds, now=self._clock(),
        )
        if not claimed.owned:
            return self._replay(identity, ledger_fp)
        try:
            if claimed.resumed:
                if (
                    claimed.row.status == "claimed"
                    and claimed.row.action_id is None
                    and claimed.row.decision_id is None
                ):
                    return self._run_owned(
                        request, actor, identity, repository,
                        request_id=request_id,
                        fencing_token=claimed.row.fencing_token,
                        wait_for_approval=wait_for_approval,
                        lifecycle_project_id=lifecycle_project_id,
                        session_id=session_id, run_id=run_id,
                    )
                return self._resume_owned(
                    request, actor, claimed.row, request_id=request_id,
                    wait_for_approval=wait_for_approval,
                    lifecycle_project_id=lifecycle_project_id,
                    session_id=session_id, run_id=run_id,
                )
            return self._run_owned(
                request, actor, identity, repository,
                request_id=request_id, fencing_token=claimed.row.fencing_token,
                wait_for_approval=wait_for_approval,
                lifecycle_project_id=lifecycle_project_id,
                session_id=session_id, run_id=run_id,
            )
        except BaseException:
            idempotency.release(
                self._conn, identity,
                expected_fencing_token=claimed.row.fencing_token,
            )
            raise

    # --------------------------------------------------------------- pipeline
    def _run_owned(  # pylint: disable=too-many-arguments,too-many-locals
        self, request: GitHubRequest, actor: ActorIdentity,
        identity: idempotency.LedgerIdentity, repository: str, *,
        request_id: str, fencing_token: int,
        wait_for_approval: bool, lifecycle_project_id: str | None,
        session_id: str | None, run_id: str | None,
    ) -> GitHubGatewayResult:
        operation = request.operation.value
        try:
            assessment = preflight.assess(request, actor.actor_id, self._config, self._client)
        except GitHubGatewayError as exc:
            self._audit("github_gateway_preflight_rejected", actor, None,
                        {"operation": operation, "repository": repository,
                         "failure_code": exc.code})
            if not isinstance(exc, (GitHubApiError, ObservationUnavailableError)):
                idempotency.update(
                    self._conn, identity, status="failed",
                    expected_fencing_token=fencing_token,
                )
            raise

        evaluation = self._evaluate(assessment)
        # ONE durability boundary for persist + audit + link, opened BEFORE
        # persist_evaluation rather than between it and the links: its inner
        # unit_of_work then defers to this owner instead of committing. Without
        # that, a crash here left a committed, audited, permanently unlinked
        # Action — the state the absent success-side audit event would have
        # been needed to detect (docs/phase2-scope.md 10.6 D9). The ledger
        # update joins the same transaction, so the row's action/decision ids
        # cannot be recorded against work that rolled back.
        with immediate_transaction(self._conn):
            action_id, decision_id, escalation_id = self._db.persist_evaluation(
                assessment.action, evaluation, request_id,
                # Structurally certain: this path only ever runs on behalf of
                # the provider gateway acting on a repository.
                initiated_by=ActionOrigin.CONNECTOR.value,
            )
            if run_id is not None:
                link_action_hierarchy(
                    self._conn, action_id, project_id=lifecycle_project_id,
                    session_id=session_id, run_id=run_id,
                )
                link_decision_hierarchy(
                    self._conn, decision_id, project_id=lifecycle_project_id,
                    session_id=session_id, run_id=run_id,
                )
            idempotency.update(
                self._conn, identity, action_id=action_id,
                decision_id=decision_id, expected_fencing_token=fencing_token,
            )
        decision = evaluation.decision_result.decision
        self._audit("github_gateway_evaluated", actor, assessment,
                    {"decision": decision.value}, decision=decision.value,
                    action_id=action_id, decision_id=decision_id)

        if decision is FinalDecision.BLOCK:
            return self._blocked(request, assessment, actor, identity, request_id,
                                 action_id, decision_id, fencing_token)

        approval_id = self._await_approval(
            assessment, actor, identity, escalation_id, decision,
            action_id=action_id, decision_id=decision_id,
            fencing_token=fencing_token,
            wait_for_approval=wait_for_approval,
        )
        return self._forward(request, assessment, evaluation, actor, identity,
                             request_id, action_id, decision_id, approval_id, decision,
                             fencing_token,
                             lifecycle_project_id=lifecycle_project_id,
                             session_id=session_id, run_id=run_id)

    def _resume_owned(  # pylint: disable=too-many-arguments
        self, request: GitHubRequest, actor: ActorIdentity,
        row: idempotency.LedgerRow, *, request_id: str,
        wait_for_approval: bool, lifecycle_project_id: str | None,
        session_id: str | None, run_id: str | None,
    ) -> GitHubGatewayResult:
        """Resume one fenced, pre-dispatch request without new governance rows."""
        if not all((row.action_id, row.decision_id, row.approval_id)):
            raise GitHubGatewayError("gateway request is not safely resumable")
        assessment = preflight.assess(
            request, actor.actor_id, self._config, self._client,
        )
        evaluation = self._evaluate(assessment)
        assert_action_matches_approved(
            self._conn, action_id=row.action_id, action=assessment.action,
        )
        if evaluation.decision_result.decision is not FinalDecision.ESCALATE:
            raise GitHubGatewayError("active policy no longer permits approved resume")
        self._settle_existing_approval(
            row.approval_id, action_id=row.action_id, decision_id=row.decision_id,
            wait_for_approval=wait_for_approval,
        )
        return self._forward(
            request, assessment, evaluation, actor, row.identity,
            request_id, row.action_id, row.decision_id, row.approval_id,
            FinalDecision.ESCALATE, row.fencing_token,
            lifecycle_project_id=lifecycle_project_id,
            session_id=session_id, run_id=run_id,
        )

    def _settle_existing_approval(
        self, approval_id: str, *, action_id: str, decision_id: str,
        wait_for_approval: bool,
    ) -> None:
        """Refuse a pending resumed request without blocking its HTTP worker."""
        if wait_for_approval:
            self._waiter.wait(
                approval_id, timeout=self._approval_timeout,
                poll_interval=self._approval_poll_interval,
            )
            return
        self._db.sweep_approval_expiry(approval_id)
        approval = load_approval(self._conn, approval_id)
        status = approval.status if approval is not None else None
        if status is ApprovalStatus.APPROVED:
            return
        error_kwargs = {
            "action_id": action_id, "decision_id": decision_id,
            "approval_id": approval_id,
        }
        if status is ApprovalStatus.REJECTED:
            raise ExecutionRejectedError(**error_kwargs)
        if status is ApprovalStatus.EXPIRED:
            raise ExecutionExpiredError(**error_kwargs)
        if status is ApprovalStatus.CANCELLED:
            raise ExecutionCancelledError(**error_kwargs)
        if status is ApprovalStatus.PENDING:
            raise ApprovalPendingError(**error_kwargs)
        raise GitHubGatewayError("gateway approval is missing")

    def _evaluate(self, assessment: GitHubAssessment) -> EvaluationResult:
        return evaluate_action(
            action=assessment.action, policy_set=self._policy_provider.get(),
            observation=assessment.connector_observation, facts_source=CONNECTOR_OBSERVED,
        )

    def _blocked(  # pylint: disable=too-many-arguments
        self, request: GitHubRequest, assessment: GitHubAssessment, actor: ActorIdentity,
        identity: idempotency.LedgerIdentity, request_id: str,
        action_id: str, decision_id: str,
        fencing_token: int,
    ) -> GitHubGatewayResult:
        self._audit("github_gateway_blocked", actor, assessment, {"decision": "BLOCK"},
                    decision="BLOCK", action_id=action_id, decision_id=decision_id)
        result = GitHubGatewayResult(
            request_id=request_id, operation=request.operation.value,
            repository=assessment.repository, decision="BLOCK", action_id=action_id,
            decision_id=decision_id, approval_id=None, forwarded=False,
            not_forwarded_reason="blocked_by_policy", warnings=assessment.warnings,
        )
        idempotency.update(
            self._conn, identity, status="blocked",
            safe_result_json=json.dumps(result.to_dict()),
            expected_fencing_token=fencing_token,
        )
        return result

    def _await_approval(  # pylint: disable=too-many-arguments
        self, assessment: GitHubAssessment, actor: ActorIdentity,
        identity: idempotency.LedgerIdentity,
        escalation_id: str | None, decision: FinalDecision,
        fencing_token: int,
        action_id: str | None = None, decision_id: str | None = None,
        wait_for_approval: bool = True,
    ) -> str | None:
        """Wait out an ESCALATE and return the approval to spend, or None.

        Returns only the id. The approver identity is NOT read from here any
        more: it is derived from the persisted row at consumption time, so
        nothing between the wait and the mint can substitute a different one.
        """
        if decision is not FinalDecision.ESCALATE:
            return None
        approval_id = escalation_id
        idempotency.update(
            self._conn, identity, approval_id=approval_id,
            status="awaiting_approval", expected_fencing_token=fencing_token,
        )
        self._audit("github_gateway_authorization_required", actor, assessment,
                    {"decision": "ESCALATE"}, decision="ESCALATE",
                    action_id=action_id, decision_id=decision_id,
                    escalation_id=escalation_id)
        if not wait_for_approval:
            raise ApprovalPendingError(
                action_id=action_id, decision_id=decision_id,
                approval_id=approval_id,
            )
        try:
            self._waiter.wait(
                approval_id, timeout=self._approval_timeout,
                poll_interval=self._approval_poll_interval,
            )
        except _DENIALS:
            idempotency.update(
                self._conn, identity, status="failed",
                expected_fencing_token=fencing_token,
            )
            raise
        return approval_id

    def _claim(  # pylint: disable=too-many-arguments,too-many-locals
        self, request: GitHubRequest, assessment: GitHubAssessment,
        evaluation: EvaluationResult, actor: ActorIdentity, *, request_id: str,
        action_id: str, decision_id: str, approval_id: str | None,
        identity: idempotency.LedgerIdentity,
        lifecycle_project_id: str | None, session_id: str | None,
        run_id: str | None,
    ) -> tuple[str, GitHubExecutionCapability]:
        """Create + authorize the execution, spending the approval with it.

        The ESCALATE path runs create -> consume -> authorize in ONE
        transaction, and mints only after it commits — the same ordering, and
        for the same reasons, as ``AgentRuntime._claim_with_approval``: the
        execution row must exist before ``escalations.authorization_execution_id``
        can name it, consumption must precede the transition so migration 030's
        trigger can verify the binding, and a capability minted before the commit
        would outlive a rolled-back consumption.
        """
        metadata: dict[str, Any] = {
            "connector": _EXECUTOR_TYPE, "operation": request.operation.value,
            "repository": assessment.repository,
        }

        def _create(capability_id: str) -> str:
            return self._executions.create_execution_checked(
                action_id=action_id, decision_id=decision_id, approval_id=approval_id,
                executor_type=_EXECUTOR_TYPE, executor_id=self._executor_id,
                request_id=request_id,
                idempotency_key=identity.execution_idempotency_key,
                project_id=lifecycle_project_id,
                session_id=session_id, run_id=run_id,
                metadata={**metadata, "capability_id": capability_id},
                actor=actor.actor_id,
            ).execution.execution_id

        if approval_id is None:
            capability = self._issue(assessment, evaluation, action_id, decision_id,
                                     consumed_approval=None)
            execution_id = _create(capability.capability_id)
            self._executions.authorize_execution(
                execution_id, actor=actor.actor_id, request_id=request_id
            )
            return execution_id, capability

        policy_version = _require_policy_version(evaluation)

        # Crash-window recovery, identical invariant to
        # AgentRuntime._claim_with_approval: if a previous attempt committed the
        # consumption and the execution claim but died before minting, the
        # single-use CAS would refuse every retry and the operation would be
        # stuck with its authority spent. Re-issuing is permitted only while the
        # execution is still `authorized` — never started, so nothing was
        # forwarded to GitHub.
        recovered = recover_consumed_approval(
            self._conn, approval_id=approval_id, decision_id=decision_id,
            action_id=action_id, active_policy_version=policy_version,
        )
        if recovered is not None:
            consumed, execution_id = recovered
            # NOT approval_authorization_consumed: that already fired for this
            # approval on the attempt that crashed, and emitting it twice would
            # make one consumption read as two.
            self._audit("approval_capability_reissued", actor, assessment,
                        consumed.audit_summary(),
                        action_id=action_id, decision_id=decision_id,
                        escalation_id=approval_id, execution_id=execution_id)
            return execution_id, self._issue(
                assessment, evaluation, action_id, decision_id,
                consumed_approval=consumed,
            )

        capability_id = f"cap_{uuid4()}"
        with owned_transaction(self._conn):
            execution_id = _create(capability_id)
            consumed = consume_and_authorize(
                self._conn, execution_id=execution_id,
                active_policy_version=policy_version,
                capability_id=capability_id, actor=actor.actor_id,
                audit_actor_id=self._executor_id, request_id=request_id,
            ).consumed
        return execution_id, self._issue(assessment, evaluation, action_id, decision_id,
                                         consumed_approval=consumed)

    def _forward(  # pylint: disable=too-many-arguments,too-many-locals
        self, request: GitHubRequest, assessment: GitHubAssessment,
        evaluation: EvaluationResult, actor: ActorIdentity,
        identity: idempotency.LedgerIdentity,
        request_id: str, action_id: str, decision_id: str, approval_id: str | None,
        decision: FinalDecision, fencing_token: int, *,
        lifecycle_project_id: str | None = None, session_id: str | None = None,
        run_id: str | None = None,
    ) -> GitHubGatewayResult:
        execution_id, capability = self._claim(
            request, assessment, evaluation, actor, request_id=request_id,
            action_id=action_id, decision_id=decision_id, approval_id=approval_id,
            identity=identity,
            lifecycle_project_id=lifecycle_project_id,
            session_id=session_id, run_id=run_id,
        )
        execution_lease = self._executions.claim_execution(
            execution_id, lease_owner=f"{self._executor_id}:{request_id}",
            lease_seconds=self._heartbeat_lease_seconds,
        )
        capability_id = capability.capability_id
        # Two operations can carry a server-owned token into the remote object
        # they create, which is the only thing that makes a lost response
        # attributable to this operation rather than to whoever else produced
        # equivalent state. Minted here, once, and persisted before dispatch.
        correlation_prefix = _CORRELATION_PREFIXES.get(type(request))
        correlation_id = _new_correlation() if correlation_prefix else None
        desired_state = _safe_desired_state(
            request, correlation_id=correlation_id,
            observed_head_sha=assessment.observation.expected_remote.get(
                "observed_head_sha"
            ),
        )
        recovery_correlation = (
            f"{correlation_prefix}:{correlation_id}"
            if correlation_id is not None else None
        )
        # After the claim commits, not before: the ledger update is its own
        # transaction (``with conn:``) and would otherwise commit the claim early.
        ledger_fields: dict[str, Any] = {
            "execution_id": execution_id,
            "status": "executing",
            "external_state_evidence_json": json.dumps(
                {"reason": "dispatch_intent", **desired_state},
                sort_keys=True, separators=(",", ":"),
            ),
        }
        if recovery_correlation is not None:
            ledger_fields["external_correlation_id"] = recovery_correlation
        idempotency.update(
            self._conn, identity, expected_fencing_token=fencing_token,
            **ledger_fields,
        )
        self._executions.start_execution(
            execution_id, actor=actor.actor_id, request_id=request_id,
            lease=execution_lease,
        )
        self._audit("github_gateway_execution_started", actor, assessment,
                    {"execution_id": execution_id}, decision=decision.value,
                    action_id=action_id, decision_id=decision_id,
                    escalation_id=approval_id)

        heartbeat = self._begin_forward_heartbeat(
            execution_lease, identity, fencing_token,
        )
        try:
            try:
                forward = self._executor.execute(
                    request, capability, actor_id=actor.actor_id, client=self._client,
                    correlation_id=correlation_id,
                )
            finally:
                if heartbeat is not None:
                    heartbeat.stop()
        except GitHubGatewayError as exc:
            if heartbeat is not None and heartbeat.failure is not None:
                self._persist_unknown(
                    execution_id, identity, fencing_token,
                    actor=actor, request_id=request_id,
                    correlation_id=recovery_correlation,
                    desired_state=desired_state,
                    reason="github_heartbeat_failed_after_dispatch",
                )
                raise GitHubGatewayError(
                    "gateway heartbeat lost execution ownership"
                ) from heartbeat.failure
            if isinstance(exc, GitHubApiError) and getattr(exc, "status_code", None) is None:
                self._persist_unknown(
                    execution_id, identity, fencing_token,
                    actor=actor, request_id=request_id,
                    correlation_id=(
                        recovery_correlation
                        or getattr(exc, "github_request_id", None)
                    ),
                    desired_state=desired_state,
                    reason="github_transport_outcome_ambiguous",
                )
                raise
            self._executions.fail_execution(
                execution_id, failure_code=getattr(exc, "code", "github_error"),
                failure_summary=type(exc).__name__, actor=actor.actor_id, request_id=request_id,
                lease=execution_lease,
            )
            self._audit("github_gateway_failed", actor, assessment,
                        {"failure_code": getattr(exc, "code", "github_error"),
                         "github_status_code": getattr(exc, "status_code", None)},
                        decision=decision.value, action_id=action_id,
                        decision_id=decision_id, escalation_id=approval_id)
            idempotency.update(
                self._conn, identity, status="failed",
                expected_fencing_token=fencing_token,
            )
            raise
        except BaseException:
            self._persist_unknown(
                execution_id, identity, fencing_token,
                actor=actor, request_id=request_id,
                correlation_id=recovery_correlation,
                desired_state=desired_state,
                reason="github_executor_interrupted_after_dispatch",
            )
            raise

        if heartbeat is not None and heartbeat.failure is not None:
            self._persist_unknown(
                execution_id, identity, fencing_token,
                actor=actor, request_id=request_id,
                correlation_id=recovery_correlation,
                desired_state=desired_state,
                reason="github_heartbeat_failed_after_dispatch",
            )
            raise GitHubGatewayError(
                "gateway heartbeat lost execution ownership"
            ) from heartbeat.failure

        response = forward.response
        correlation_id = _external_correlation(forward)
        result = GitHubGatewayResult(
            request_id=request_id, operation=request.operation.value,
            repository=assessment.repository, decision=decision.value, action_id=action_id,
            decision_id=decision_id, approval_id=approval_id, forwarded=True,
            execution_id=execution_id, capability_id=capability_id,
            execution_status=ExecutionStatus.SUCCEEDED, github_status_code=response.status_code,
            github_request_id=response.request_id, github_result=forward.normalized,
            warnings=assessment.warnings,
        )
        try:
            with owned_transaction(self._conn):
                self._audit("github_gateway_forwarded", actor, assessment,
                            {"github_status_code": response.status_code},
                            decision=decision.value, action_id=action_id,
                            decision_id=decision_id, escalation_id=approval_id)
                self._executions.complete_execution(
                    execution_id,
                    result_summary=(
                        f"github {request.operation.value} {response.status_code}"
                    ),
                    observed_effects={"safe_result": result.to_dict()},
                    actor=actor.actor_id, request_id=request_id,
                    lease=execution_lease,
                )
                self._audit("github_gateway_succeeded", actor, assessment,
                            {"github_status_code": response.status_code,
                             "github_request_id": response.request_id},
                            decision=decision.value, action_id=action_id,
                            decision_id=decision_id, escalation_id=approval_id)
                idempotency.update(
                    self._conn, identity, status="succeeded",
                    safe_result_json=json.dumps(result.to_dict()),
                    external_correlation_id=correlation_id,
                    expected_fencing_token=fencing_token,
                )
        except BaseException:
            self._persist_unknown(
                execution_id, identity, fencing_token,
                actor=actor, request_id=request_id,
                correlation_id=correlation_id,
                desired_state=desired_state,
                reason="github_terminal_reporting_failed",
            )
            raise
        return result

    def _begin_forward_heartbeat(
        self, execution_lease: ExecutionLease, identity: idempotency.LedgerIdentity,
        fencing_token: int,
    ) -> LeaseHeartbeat | None:
        """Renew execution and gateway-ledger ownership during provider I/O."""
        if self._heartbeat_factory is None:
            return None

        def _beat(conn: sqlite3.Connection) -> None:
            ExecutionService(conn).heartbeat_execution(
                execution_lease, lease_seconds=self._heartbeat_lease_seconds,
            )
            idempotency.heartbeat(
                conn, identity, expected_fencing_token=fencing_token,
                lease_seconds=self._heartbeat_lease_seconds,
            )

        heartbeat = LeaseHeartbeat(
            self._heartbeat_factory, _beat,
            interval_seconds=self._heartbeat_interval,
        )
        heartbeat.start()
        return heartbeat

    def _persist_unknown(  # pylint: disable=too-many-arguments
        self, execution_id: str, identity: idempotency.LedgerIdentity,
        fencing_token: int, *, actor: ActorIdentity, request_id: str,
        correlation_id: str | None, desired_state: dict[str, Any], reason: str,
    ) -> None:
        """Durably quarantine an operation whose external outcome is uncertain."""
        evidence = {"reason": reason, **desired_state}
        try:
            with owned_transaction(self._conn):
                self._executions.mark_execution_unknown(
                    execution_id, actor=actor.actor_id, request_id=request_id,
                )
                idempotency.update(
                    self._conn, identity, status="unknown",
                    external_correlation_id=correlation_id,
                    external_state_evidence_json=json.dumps(
                        evidence, sort_keys=True, separators=(",", ":")
                    ),
                    expected_fencing_token=fencing_token,
                )
        except Exception:  # pylint: disable=broad-except
            # Preserve the initiating failure. The executing ledger row remains
            # non-reclaimable, so even a failed recovery write cannot redispatch.
            pass

    # --------------------------------------------------------------- helpers
    def _issue(  # pylint: disable=too-many-arguments
        self, assessment: GitHubAssessment, evaluation: EvaluationResult,
        action_id: str, decision_id: str, *, consumed_approval: ConsumedApproval | None,
    ) -> GitHubExecutionCapability:
        policy_set = self._policy_provider.get()
        common = {
            "request_fingerprint": assessment.request_fingerprint,
            "assessment_fingerprint": assessment.assessment_fingerprint,
            "action_id": action_id, "decision_id": decision_id,
            "decision": evaluation.decision_result.decision.value,
            "policy_version": policy_set.policy_version,
            "policy_digest": policy_digest(policy_set),
            "ttl_seconds": self._config.default_capability_ttl_seconds,
            "warnings": tuple(assessment.warnings) + tuple(evaluation.decision_result.reasons),
        }
        if consumed_approval is None:
            return self._registry.issue_engine(approval_reference=None, **common)
        # issue_approver derives the approver from the persisted reviewer and
        # sets approval_reference itself, so neither can be supplied here.
        return self._registry.issue_approver(
            consumed_approval=consumed_approval, **common
        )

    def _replay(
        self, identity: idempotency.LedgerIdentity, ledger_fp: str,
    ) -> GitHubGatewayResult:
        row = idempotency.load(self._conn, identity)
        if row is None:
            raise IdempotencyConflictError(detail="idempotency claim lost")
        if row.request_fingerprint != ledger_fp:
            raise IdempotencyConflictError()
        if row.status in idempotency.TERMINAL_STATUSES and row.safe_result is not None:
            return _result_from_dict(row.safe_result)
        recovered_status = {
            "succeeded": ExecutionStatus.SUCCEEDED,
            "failed": ExecutionStatus.FAILED,
        }.get(row.status)
        decision_row = self._conn.execute(
            "SELECT decision FROM decisions WHERE decision_id = ?",
            (row.decision_id,),
        ).fetchone() if row.decision_id else None
        decision = str(decision_row[0]) if decision_row is not None else ""
        return GitHubGatewayResult(
            request_id="(replayed)", operation=row.operation, repository=row.repository,
            decision=decision, action_id=row.action_id or "",
            decision_id=row.decision_id or "",
            approval_id=row.approval_id, forwarded=False,
            not_forwarded_reason=f"request_{row.status}", execution_id=row.execution_id,
            execution_status=recovered_status,
        )

    def _audit(  # pylint: disable=too-many-arguments
        self, event_type: str, actor: ActorIdentity, assessment: GitHubAssessment | None,
        extra: dict[str, Any], *, decision: str | None = None,
        action_id: str | None = None, decision_id: str | None = None,
        escalation_id: str | None = None, execution_id: str | None = None,
    ) -> None:
        """Append one gateway audit event with REAL linkage.

        These ids used to be passed as ``action_id=None`` and duplicated into
        metadata_json, which cannot be joined or indexed — the audit's "weak
        audit linkage" finding. Only preflight rejection legitimately has no
        action: it fires before the action is persisted.
        """
        metadata: dict[str, Any] = {
            "audit_schema_version": "1.0", "actor": actor.to_dict(), **extra,
        }
        if assessment is not None:
            metadata.update(assessment.observation.to_metadata())
            metadata["request_fingerprint"] = assessment.request_fingerprint
            metadata["assessment_fingerprint"] = assessment.assessment_fingerprint
        with unit_of_work(self._conn):
            append_audit_event(
                self._conn, event_type=event_type,
                actor_type=_audit_actor_type(actor), actor_id=actor.actor_id,
                action_id=action_id, decision_id=decision_id,
                escalation_id=escalation_id, execution_id=execution_id,
                decision=decision, metadata=metadata,
            )


def _result_from_dict(data: dict[str, Any]) -> GitHubGatewayResult:
    status = data.get("execution_status")
    return GitHubGatewayResult(
        request_id=data["request_id"], operation=data["operation"],
        repository=data["repository"], decision=data["decision"], action_id=data["action_id"],
        decision_id=data["decision_id"], approval_id=data.get("approval_id"),
        forwarded=bool(data.get("forwarded")),
        not_forwarded_reason=data.get("not_forwarded_reason"),
        execution_id=data.get("execution_id"), capability_id=data.get("capability_id"),
        execution_status=ExecutionStatus(status) if status else None,
        github_status_code=data.get("github_status_code"),
        github_request_id=data.get("github_request_id"),
        github_result=data.get("github_result"),
        warnings=tuple(data.get("warnings", ())),
    )
