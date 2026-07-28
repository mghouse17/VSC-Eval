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
import sqlite3
from datetime import UTC, datetime
from typing import Any, Callable
from uuid import uuid4

from voscus.agent_runtime import (
    ApprovalWaiter,
    ExecutionCancelledError,
    ExecutionExpiredError,
    ExecutionRejectedError,
    ExecutionTimedOutError,
)
from voscus.capabilities import ActorIdentity
from voscus.db.execution_service import ExecutionService
from voscus.db.service import DatabaseService
from voscus.db.store import append_audit_event
from voscus.domain_model.enums import ExecutionStatus
from voscus.engine.orchestrator import EvaluationResult, evaluate_action
from voscus.engine.provenance import CONNECTOR_OBSERVED
from voscus.engine.types import FinalDecision
from voscus.policy_provider import PolicyProvider
from voscus.github_gateway import idempotency, preflight
from voscus.github_gateway.authorization import CapabilityRegistry, GitHubExecutionCapability
from voscus.github_gateway.auth import GitHubCredential
from voscus.github_gateway.client import GitHubClient
from voscus.github_gateway.config import GitHubGatewayConfig
from voscus.github_gateway.errors import GitHubGatewayError, IdempotencyConflictError
from voscus.github_gateway.executor import GitHubExecutor
from voscus.github_gateway.fingerprint import ledger_fingerprint
from voscus.github_gateway.models import GitHubGatewayResult, GitHubRequest
from voscus.github_gateway.policy import policy_digest
from voscus.github_gateway.preflight import GitHubAssessment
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
    ) -> None:
        self._conn = conn
        self._config = config or GitHubGatewayConfig.from_config()
        self._client = GitHubClient(credential, transport, self._config)
        self._policy_provider = policy_provider or PolicyProvider.from_file(
            self._config.policy_path
        )
        self._clock = clock or (lambda: datetime.now(UTC))
        self._registry = registry or CapabilityRegistry(clock=self._clock)
        self._executor = GitHubExecutor(self._config, self._registry)
        self._db = DatabaseService(conn)
        self._executions = ExecutionService(conn)
        self._waiter = waiter or ApprovalWaiter(conn)
        self._executor_id = executor_id
        self._approval_timeout = approval_timeout
        self._approval_poll_interval = approval_poll_interval

    # ------------------------------------------------------------------ public
    def execute(
        self, request: GitHubRequest, *, actor: ActorIdentity, idempotency_key: str
    ) -> GitHubGatewayResult:
        """Run one typed GitHub operation through the governed gateway path."""
        if not idempotency_key or not idempotency_key.strip():
            raise GitHubGatewayError("an idempotency_key is required")
        ledger_fp = ledger_fingerprint(request)
        repository = f"{request.owner}/{request.repository}"
        owned = idempotency.claim(
            self._conn, idempotency_key=idempotency_key, request_fingerprint=ledger_fp,
            operation=request.operation.value, repository=repository,
        )
        if not owned:
            return self._replay(idempotency_key, ledger_fp)
        return self._run_owned(request, actor, idempotency_key, repository)

    # --------------------------------------------------------------- pipeline
    def _run_owned(  # pylint: disable=too-many-locals
        self, request: GitHubRequest, actor: ActorIdentity,
        idempotency_key: str, repository: str,
    ) -> GitHubGatewayResult:
        request_id = f"req_{uuid4()}"
        operation = request.operation.value
        try:
            assessment = preflight.assess(request, actor.actor_id, self._config, self._client)
        except GitHubGatewayError as exc:
            self._audit("github_gateway_preflight_rejected", actor, None,
                        {"operation": operation, "repository": repository,
                         "failure_code": exc.code})
            idempotency.update(self._conn, idempotency_key, status="failed")
            raise

        evaluation = self._evaluate(assessment)
        action_id, decision_id, escalation_id = self._db.persist_evaluation(
            assessment.action, evaluation, request_id
        )
        idempotency.update(self._conn, idempotency_key, action_id=action_id,
                           decision_id=decision_id)
        decision = evaluation.decision_result.decision
        self._audit("github_gateway_evaluated", actor, assessment,
                    {"decision": decision.value}, decision=decision.value)

        if decision is FinalDecision.BLOCK:
            return self._blocked(request, assessment, actor, idempotency_key, request_id,
                                 action_id, decision_id)

        approval_id, capability = self._authorize(
            assessment, evaluation, actor, idempotency_key, action_id, decision_id, escalation_id,
            decision,
        )
        return self._forward(request, assessment, actor, idempotency_key, request_id,
                             action_id, decision_id, approval_id, capability, decision)

    def _evaluate(self, assessment: GitHubAssessment) -> EvaluationResult:
        return evaluate_action(
            action=assessment.action, policy_set=self._policy_provider.get(),
            observation=assessment.connector_observation, facts_source=CONNECTOR_OBSERVED,
        )

    def _blocked(  # pylint: disable=too-many-arguments
        self, request: GitHubRequest, assessment: GitHubAssessment, actor: ActorIdentity,
        idempotency_key: str, request_id: str, action_id: str, decision_id: str,
    ) -> GitHubGatewayResult:
        self._audit("github_gateway_blocked", actor, assessment, {"decision": "BLOCK"},
                    decision="BLOCK")
        result = GitHubGatewayResult(
            request_id=request_id, operation=request.operation.value,
            repository=assessment.repository, decision="BLOCK", action_id=action_id,
            decision_id=decision_id, approval_id=None, forwarded=False,
            not_forwarded_reason="blocked_by_policy", warnings=assessment.warnings,
        )
        idempotency.update(self._conn, idempotency_key, status="blocked",
                           safe_result_json=json.dumps(result.to_dict()))
        return result

    def _authorize(  # pylint: disable=too-many-arguments
        self, assessment: GitHubAssessment, evaluation: EvaluationResult,
        actor: ActorIdentity, idempotency_key: str, action_id: str, decision_id: str,
        escalation_id: str | None, decision: FinalDecision,
    ) -> tuple[str | None, GitHubExecutionCapability]:
        if decision is not FinalDecision.ESCALATE:
            capability = self._issue(assessment, evaluation, action_id, decision_id, approver=None)
            return None, capability
        approval_id = escalation_id
        idempotency.update(self._conn, idempotency_key, approval_id=approval_id,
                           status="awaiting_approval")
        self._audit("github_gateway_authorization_required", actor, assessment,
                    {"decision": "ESCALATE"}, decision="ESCALATE")
        try:
            approval = self._waiter.wait(
                approval_id, timeout=self._approval_timeout,
                poll_interval=self._approval_poll_interval,
            )
        except _DENIALS:
            idempotency.update(self._conn, idempotency_key, status="failed")
            raise
        approver = ActorIdentity(actor_type="human", actor_id=approval.reviewer or "approver")
        capability = self._issue(assessment, evaluation, action_id, decision_id, approver=approver)
        return approval_id, capability

    def _forward(  # pylint: disable=too-many-arguments,too-many-locals
        self, request: GitHubRequest, assessment: GitHubAssessment, actor: ActorIdentity,
        idempotency_key: str, request_id: str, action_id: str, decision_id: str,
        approval_id: str | None, capability: GitHubExecutionCapability, decision: FinalDecision,
    ) -> GitHubGatewayResult:
        capability_id = capability.capability_id
        execution = self._executions.create_execution_checked(
            action_id=action_id, decision_id=decision_id, approval_id=approval_id,
            executor_type=_EXECUTOR_TYPE, executor_id=self._executor_id, request_id=request_id,
            idempotency_key=idempotency_key,
            metadata={"connector": _EXECUTOR_TYPE, "operation": request.operation.value,
                      "repository": assessment.repository, "capability_id": capability_id},
            actor=actor.actor_id,
        ).execution
        execution_id = execution.execution_id
        idempotency.update(self._conn, idempotency_key, execution_id=execution_id,
                           status="executing")
        self._executions.authorize_execution(
            execution_id, actor=actor.actor_id, request_id=request_id
        )
        self._executions.start_execution(execution_id, actor=actor.actor_id, request_id=request_id)
        self._audit("github_gateway_execution_started", actor, assessment,
                    {"execution_id": execution_id}, decision=decision.value)

        try:
            forward = self._executor.execute(
                request, capability, actor_id=actor.actor_id, client=self._client
            )
        except GitHubGatewayError as exc:
            self._executions.fail_execution(
                execution_id, failure_code=getattr(exc, "code", "github_error"),
                failure_summary=type(exc).__name__, actor=actor.actor_id, request_id=request_id,
            )
            self._audit("github_gateway_failed", actor, assessment,
                        {"failure_code": getattr(exc, "code", "github_error"),
                         "github_status_code": getattr(exc, "status_code", None)},
                        decision=decision.value)
            idempotency.update(self._conn, idempotency_key, status="failed")
            raise

        response = forward.response
        result = GitHubGatewayResult(
            request_id=request_id, operation=request.operation.value,
            repository=assessment.repository, decision=decision.value, action_id=action_id,
            decision_id=decision_id, approval_id=approval_id, forwarded=True,
            execution_id=execution_id, capability_id=capability_id,
            execution_status=ExecutionStatus.SUCCEEDED, github_status_code=response.status_code,
            github_request_id=response.request_id, github_result=forward.normalized,
            warnings=assessment.warnings,
        )
        self._audit("github_gateway_forwarded", actor, assessment,
                    {"github_status_code": response.status_code}, decision=decision.value)
        self._executions.complete_execution(
            execution_id, result_summary=f"github {request.operation.value} {response.status_code}",
            observed_effects={"safe_result": result.to_dict()},
            actor=actor.actor_id, request_id=request_id,
        )
        self._audit("github_gateway_succeeded", actor, assessment,
                    {"github_status_code": response.status_code,
                     "github_request_id": response.request_id}, decision=decision.value)
        idempotency.update(self._conn, idempotency_key, status="succeeded",
                           safe_result_json=json.dumps(result.to_dict()))
        return result

    # --------------------------------------------------------------- helpers
    def _issue(  # pylint: disable=too-many-arguments
        self, assessment: GitHubAssessment, evaluation: EvaluationResult,
        action_id: str, decision_id: str, *, approver: ActorIdentity | None,
    ) -> GitHubExecutionCapability:
        policy_set = self._policy_provider.get()
        common = {
            "request_fingerprint": assessment.request_fingerprint,
            "assessment_fingerprint": assessment.assessment_fingerprint,
            "action_id": action_id, "decision_id": decision_id,
            "decision": evaluation.decision_result.decision.value,
            "policy_version": policy_set.policy_version,
            "policy_digest": policy_digest(policy_set), "approval_reference": None,
            "ttl_seconds": self._config.default_capability_ttl_seconds,
            "warnings": tuple(assessment.warnings) + tuple(evaluation.decision_result.reasons),
        }
        if approver is None:
            return self._registry.issue_engine(**common)
        return self._registry.issue_approver(approver=approver, **common)

    def _replay(self, idempotency_key: str, ledger_fp: str) -> GitHubGatewayResult:
        row = idempotency.load(self._conn, idempotency_key)
        if row is None:
            raise IdempotencyConflictError(detail="idempotency claim lost")
        if row.request_fingerprint != ledger_fp:
            raise IdempotencyConflictError()
        if row.status in idempotency.TERMINAL_STATUSES and row.safe_result is not None:
            return _result_from_dict(row.safe_result)
        return GitHubGatewayResult(
            request_id="(replayed)", operation=row.operation, repository=row.repository,
            decision="", action_id=row.action_id or "", decision_id=row.decision_id or "",
            approval_id=row.approval_id, forwarded=False,
            not_forwarded_reason=f"request_{row.status}", execution_id=row.execution_id,
        )

    def _audit(  # pylint: disable=too-many-arguments
        self, event_type: str, actor: ActorIdentity, assessment: GitHubAssessment | None,
        extra: dict[str, Any], *, decision: str | None = None,
    ) -> None:
        metadata: dict[str, Any] = {
            "audit_schema_version": "1.0", "actor": actor.to_dict(), **extra,
        }
        if assessment is not None:
            metadata.update(assessment.observation.to_metadata())
            metadata["request_fingerprint"] = assessment.request_fingerprint
            metadata["assessment_fingerprint"] = assessment.assessment_fingerprint
        append_audit_event(
            self._conn, event_type=event_type, actor_type=_audit_actor_type(actor),
            actor_id=actor.actor_id, action_id=None, decision=decision, metadata=metadata,
        )
        self._conn.commit()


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
